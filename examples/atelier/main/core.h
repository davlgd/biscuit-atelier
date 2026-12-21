/* Shared by the real device and the host walkthrough.
 * The caller serializes access and keeps the token separate from the arena. */
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BS_PARSE_SCRATCH 32
#define BS_RE_MAX_INSTS 64
#define BISCUIT_BUNDLED_ECDSA
#define BISCUIT_WITH_P256
#define BISCUIT_IMPLEMENTATION
#include "atelier_key.h"
#include "biscuit.h"

#include "records.h"
enum { TEXT = 2048, CAPACITY = 32768, REPLY = 384 };

typedef struct {
  const char *name;
  bs_alg alg;
  uint32_t mask;
  size_t offset, width;
} suite;
static const suite suites[] = {
    {"ed25519", BS_ALG_ED25519, BS_ALLOW_ED25519, 0, 32},
    {"p256", BS_ALG_SECP256R1, BS_ALLOW_P256, 32, 33},
    {"p384", BS_ALG_SECP384R1, BS_ALLOW_P384, 65, 49},
};
_Static_assert(sizeof root_keys == 114, "unexpected key bundle");

static records list;
static uint64_t deadline;
static uint32_t samples;
static int last;
static void *workspace;
static bool storage_fault;
static uint64_t clock_us(void);
static bool save_records(const records *next);
static bool temperature(int *out);
static unsigned stack_free(void);
static unsigned heap_free(void);
static void indicator(const char *result, const char *op);
static const char station[] = STATION_NAME;

static bool public_op(const char *op) {
  return !strcmp(op, "read") || !strcmp(op, "record") || !strcmp(op, "open");
}

enum { HISTORY = 20, ACTIVITY_BYTES = 4096, REF_BYTES = 8 };
typedef struct {
  uint64_t at, us;
  size_t peak;
  unsigned stack;
  int reading;
  bool show, usb;
  const char *alg;
  char op[7], status[10], ref[2 * REF_BYTES + 1];
} event_row;

static struct {
  event_row rows[HISTORY];
  size_t next, count;
} history;

/* A display hint only. Never compare a truncated ID to authorize or revoke. */
static void display_id(char *ref, const uint8_t *bytes) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < REF_BYTES; i++) {
    ref[2 * i] = digits[bytes[i] >> 4];
    ref[2 * i + 1] = digits[bytes[i] & 15];
  }
  ref[2 * REF_BYTES] = 0;
}

/* The caller owns a dedicated USB buffer. Snapshot under the station lock,
 * release it before sending, never consume entries on read. */
static size_t activity(char *buf, size_t cap) {
  uint64_t now = clock_us();
  int len =
      snprintf(buf, cap,
               "{\"status\":\"activity\",\"station\":\"%s\",\"entries\":%zu,"
               "\"fault\":%d,\"window\":%" PRIu64 ",\"events\":[",
               station, list.count, (int)storage_fault,
               now < deadline ? (deadline - now) / 1000 : 0);
  if (len < 0 || (size_t)len >= cap)
    return 0;
  size_t used = (size_t)len;
  for (size_t i = 0; i < history.count; i++) {
    const event_row *e =
        &history.rows[(history.next + HISTORY - 1 - i) % HISTORY];
    char temp[16] = "null";
    if (e->show) {
      len = snprintf(temp, sizeof temp, "%d", e->reading);
      if (len < 0 || (size_t)len >= sizeof temp)
        return 0;
    }
    len = snprintf(
        buf + used, cap - used,
        "%s{\"age\":%" PRIu64 ",\"via\":\"%s\",\"op\":\"%s\",\"status\":\"%s\","
        "\"alg\":\"%s\",\"ref\":\"%s\",\"temp\":%s,\"us\":%" PRIu64
        ",\"peak\":%zu,\"stack\":%u}",
        i ? "," : "", (now - e->at) / 1000, e->usb ? "USB" : "HTTP", e->op,
        e->status, e->alg, e->ref, temp, e->us, e->peak, e->stack);
    if (len < 0 || (size_t)len >= cap - used)
      return 0;
    used += (size_t)len;
  }
  if (cap - used < 3)
    return 0;
  memcpy(buf + used, "]}", 3);
  return used + 2;
}

static const char *remember(const record_id *id) {
  if (list.count >= MAX_IDS)
    return "full";
  records next = list;
  next.ids[next.count++] = *id;
  if (!save_records(&next)) {
    storage_fault = true;
    return "storage";
  }
  list = next;
  return "stored";
}

static bs_context_fact text_fact(bs_value *value, const char *name,
                                 const char *text) {
  value->kind = BS_T_STRING;
  value->as.data = bs_span_make(text, strlen(text));
  bs_context_fact f = {bs_span_make(name, strlen(name)), value, 1};
  return f;
}

typedef struct {
  bs_decision decision;
  bs_diagnostics info;
  uint64_t us;
  int reading;
  bool show;
  const char *alg;
  char ref[2 * REF_BYTES + 1];
} result;

/* Only the USB command loop may submit management operations. */
static const char *act(const char *op, bs_span text, bool usb, result *out) {
  static uint8_t decoded[1536 + BS_ALIGN_MAX];
  bs_arena scratch;
  bs_span raw;
  bs_token token;
  if (usb && !strcmp(op, "info"))
    return "ready";
  if (usb && !strcmp(op, "clear") &&
      bs_span_eq(text, bs_span_make("CLEAR", 5))) {
    records empty = {0};
    if (!save_records(&empty)) {
      storage_fault = true;
      return "storage";
    }
    list = empty;
    storage_fault = false;
    deadline = 0;
    return "cleared";
  }
  if (storage_fault)
    return "storage";
  bool revoke = usb && !strcmp(op, "revoke");
  if (!public_op(op) && !revoke)
    return "invalid";
  if (!text.n || text.n > TEXT ||
      bs_arena_init(&scratch, decoded, sizeof decoded) != BS_OK ||
      bs_base64url_decode(&scratch, text, &raw) != BS_OK || raw.n > 1536 ||
      bs_arena_init(&scratch, workspace, CAPACITY) != BS_OK || !raw.n)
    return "invalid";
  /* The pinned public low-level parser assumes an Ed25519 root. Use
   * the header's bounded parser only for framing and routing. Each mask
   * accepts just that suite throughout the chain. The public request API
   * re-parses and verifies the same immutable bytes before any effect. */
  const suite *selected = NULL;
  for (size_t i = 0; i < sizeof suites / sizeof suites[0]; i++) {
    bs_arena_reset(&scratch);
    if (bs_parse_limited(&scratch, raw, &token, suites[i].mask, 0, 6,
                         suites[i].alg) == BS_OK) {
      selected = &suites[i];
      break;
    }
  }
  if (!selected || !token.sealed || token.has_root_key_id || !token.block_count)
    return "invalid";
  bs_request req = bs_request_default();
  req.root.alg = selected->alg;
  req.root.key = bs_span_make(root_keys + selected->offset, selected->width);
  req.token = raw;
  req.max_blocks = 6;
  req.max_token_bytes = 1536;
  req.limits = bs_limits_tiny();
  req.algorithms = selected->mask;
  req.external_algorithms = 0;
  bs_span id = bs_token_revocation_id(&token, token.block_count - 1);
  if (!id.p || !valid_record((uint8_t)selected->alg, id.n))
    return "invalid";
  record_id last_id = {.alg = (uint8_t)selected->alg, .len = (uint8_t)id.n};
  memcpy(last_id.bytes, id.p, id.n);
  bs_span denied[MAX_IDS];
  for (size_t i = 0; i < list.count; i++) {
    const record_id *entry = &list.ids[i];
    if (entry->alg == last_id.alg)
      denied[req.revoked_count++] = bs_span_make(entry->bytes, entry->len);
  }
  req.revoked = denied;
  const char *policy = !strcmp(op, "read")     ? "allow if right(\"read\");"
                       : !strcmp(op, "record") ? "allow if right(\"record\");"
                                               : "allow if right(\"open\");";
  req.authorizer = bs_span_make(policy, strlen(policy));
  uint64_t start = clock_us();
  bs_value v[4] = {0};
  v[3].kind = BS_T_BOOL;
  v[3].as.boolean = samples != 0;
  bs_context_fact facts[4] = {
      text_fact(&v[0], "station", station),
      text_fact(&v[1], "operation", op),
      text_fact(&v[2], "window", start < deadline ? "open" : "closed"),
      {bs_span_make("saved", 5), &v[3], 1}};
  req.context = facts;
  req.context_count = 4;
  out->decision =
      bs_verify_and_authorize_ex(&req, workspace, CAPACITY, &out->info);
  uint64_t end = clock_us();
  out->us = end - start;
  bs_decision d = out->decision;
  if (d.status != BS_OK)
    return revoke ? "invalid" : "error";
  /* Only publish the display reference once this same input has verified. */
  out->alg = selected->name;
  /* Keep Ed25519 display IDs stable. Skip the common DER header for
   * ECDSA. valid_record guarantees at least REF_BYTES bytes. */
  size_t offset = last_id.alg == BS_ALG_ED25519 ? 0 : last_id.len - REF_BYTES;
  display_id(out->ref, last_id.bytes + offset);
  if (revoke)
    return d.kind == BS_DECISION_REVOKED ? "duplicate" : remember(&last_id);
  if (d.kind == BS_DECISION_REVOKED)
    return "revoked";
  if (d.kind != BS_DECISION_ALLOW || !d.has_policy || d.policy ||
      d.failed_count)
    return "deny";
  if (!strcmp(op, "open")) {
    if (end > UINT64_MAX - 30000000U)
      return "error";
    deadline = end + 30000000U;
  } else {
    if (!temperature(&out->reading))
      return "sensor";
    if (!strcmp(op, "record")) {
      if (samples == UINT32_MAX)
        return "full";
      last = out->reading;
      samples++;
    }
    out->show = true;
  }
  return "allow";
}

static size_t execute(const char *op, bs_span token_text, bool usb,
                      char reply[REPLY]) {
  result r = {.alg = ""};
  const char *status = act(op, token_text, usb, &r);
  if (strcmp(op, "info"))
    indicator(status, op);
  uint64_t now = clock_us();
  if (public_op(op) ||
      (usb && (!strcmp(op, "revoke") || !strcmp(op, "clear")))) {
    event_row *e = &history.rows[history.next];
    if (strlen(op) < sizeof e->op && strlen(status) < sizeof e->status) {
      *e = (event_row){.at = now,
                       .alg = r.alg,
                       .us = r.us,
                       .peak = r.decision.arena_peak,
                       .stack = stack_free(),
                       .reading = r.show ? r.reading : 0,
                       .show = r.show,
                       .usb = usb};
      memcpy(e->op, op, strlen(op) + 1);
      memcpy(e->status, status, strlen(status) + 1);
      memcpy(e->ref, r.ref, sizeof r.ref);
      history.next = (history.next + 1) % HISTORY;
      if (history.count < HISTORY)
        history.count++;
    }
  }
  int len = snprintf(
      reply, REPLY,
      "{\"station\":\"%s\",\"alg\":\"%s\",\"status\":\"%s\",\"temp\":%d,"
      "\"last\":%d,"
      "\"count\":%" PRIu32 ",\"window\":%" PRIu64 ",\"us\":%" PRIu64 ","
      "\"peak\":%zu,\"failed\":%zu,\"stack\":%u,\"heap\":%u,\"entries\":%zu,"
      "\"stage\":%d,\"resource\":%d,\"fault\":%d}",
      station, r.alg, status, r.show ? r.reading : 0, r.show ? last : 0,
      r.show ? samples : 0, now < deadline ? (deadline - now) / 1000 : 0, r.us,
      r.decision.arena_peak, r.decision.failed_count, stack_free(), heap_free(),
      usb ? list.count : 0, (int)r.info.stage, (int)r.info.pressure.resource,
      (int)storage_fault);
  return len > 0 && len < REPLY ? (size_t)len : 0;
}
