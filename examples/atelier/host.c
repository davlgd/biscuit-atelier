/* Scripted clock, storage and temperature. Never built into the firmware. */
#include "main/core.h"
static uint8_t persisted[BLOB] = {1, 0};
static size_t stored = 2;
static uint64_t tick;
static bool fail;
static bool offline;
static uint64_t clock_us(void) { return tick; }
static bool temperature(int *out) {
  if (offline)
    return false;
  *out = 234;
  return true;
}
static unsigned stack_free(void) { return 0; }
static unsigned heap_free(void) { return 0; }
static void indicator(const char *status, const char *op) {
  (void)status;
  (void)op;
}
static bool save_records(const records *next) {
  if (fail)
    return false;
  stored = encode_records(persisted, next);
  return stored != 0;
}
int main(void) {
  workspace = malloc(CAPACITY);
  if (!workspace)
    return 1;
  char line[2 * BLOB + 64], reply[ACTIVITY_BYTES];
  while (fgets(line, sizeof line, stdin)) {
    line[strcspn(line, "\n")] = 0;
    /* Test-only exchange between two scripted hosts, never over USB. */
    if (!strcmp(line, "DUMP")) {
      for (size_t i = 0; i < stored; i++)
        printf("%02x", (unsigned)persisted[i]);
      puts("");
      fflush(stdout);
      continue;
    }
    if (!strncmp(line, "LOAD ", 5)) {
      size_t n = strlen(line + 5);
      if (n % 2 || n / 2 > BLOB || strspn(line + 5, "0123456789abcdef") != n)
        return 2;
      stored = n / 2;
      for (size_t i = 0; i < stored; i++)
        if (sscanf(line + 5 + 2 * i, "%2hhx", &persisted[i]) != 1)
          return 2;
      continue;
    }
    if (!strcmp(line, "REBOOT")) {
      deadline = tick = samples = 0;
      last = 0;
      storage_fault = !decode_records(&list, persisted, stored);
      memset(&history, 0, sizeof history);
      fail = offline = false;
      continue;
    }
    if (!strcmp(line, "SENSOR")) {
      offline = !offline;
      continue;
    }
    if (!strcmp(line, "EXPIRE")) {
      tick = deadline;
      continue;
    }
    if (!strcmp(line, "FAIL")) {
      fail = true;
      continue;
    }
    char *text = strchr(line, ' ');
    if (!text)
      return 2;
    *text++ = 0;
    bool usb = line[0] == '+';
    size_t n = usb && !strcmp(line + 1, "activity") && !*text
                   ? activity(reply, sizeof reply)
                   : execute(line + (usb ? 1 : 0),
                             bs_span_make(text, strlen(text)), usb, reply);
    if (!n)
      return 3;
    puts(reply);
    fflush(stdout);
  }
  free(workspace);
  return 0;
}
