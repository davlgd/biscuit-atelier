/* Shared on-flash format. Version 1 was Ed25519-only. Version 2 prefixes
 * each full signature with the suite tag and its exact byte length. */
enum {
  MAX_IDS = 16,
  ID_LEN = BS_EC_MAX_DER,
  BLOB = 2 + MAX_IDS * (2 + ID_LEN)
};
typedef struct {
  uint8_t alg, len, bytes[ID_LEN];
} record_id;
typedef struct {
  record_id ids[MAX_IDS];
  size_t count;
} records;

static bool valid_record(uint8_t alg, size_t n) {
  switch (alg) {
  case BS_ALG_ED25519:
    return n == 64;
  case BS_ALG_SECP256R1:
    return n >= 8 && n <= 72;
  case BS_ALG_SECP384R1:
    return n >= 8 && n <= ID_LEN;
  default:
    return false;
  }
}

static bool decode_records(records *out, const uint8_t *bytes, size_t n) {
  if (n < 2 || n > BLOB || (bytes[0] != 1 && bytes[0] != 2) ||
      bytes[1] > MAX_IDS)
    return false;
  size_t pos = 2;
  records next = {0};
  next.count = bytes[1];
  for (size_t i = 0; i < next.count; i++) {
    record_id *id = &next.ids[i];
    id->alg = BS_ALG_ED25519;
    id->len = 64;
    if (bytes[0] == 2) {
      if (n - pos < 2)
        return false;
      id->alg = bytes[pos++];
      id->len = bytes[pos++];
    }
    if (!valid_record(id->alg, id->len) || id->len > n - pos)
      return false;
    memcpy(id->bytes, bytes + pos, id->len);
    pos += id->len;
  }
  if (pos != n)
    return false;
  *out = next;
  return true;
}

static size_t encode_records(uint8_t bytes[BLOB], const records *next) {
  if (next->count > MAX_IDS)
    return 0;
  bytes[0] = 2;
  bytes[1] = (uint8_t)next->count;
  size_t pos = 2;
  for (size_t i = 0; i < next->count; i++) {
    const record_id *id = &next->ids[i];
    if (!valid_record(id->alg, id->len))
      return 0;
    bytes[pos++] = id->alg;
    bytes[pos++] = id->len;
    memcpy(bytes + pos, id->bytes, id->len);
    pos += id->len;
  }
  return pos;
}
