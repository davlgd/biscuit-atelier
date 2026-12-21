/* Synchronous single-slot handoff. The submitting task owns gate from
 * publication through acknowledgement. It may time out only BEFORE
 * publication. Never delete or suspend a submitter while it holds gate.
 * The worker never takes gate or performs transport I/O. */
typedef struct {
  const char *op;
  span text;
  bool usb;
  char *reply;
  size_t capacity;
} request;

static SemaphoreHandle_t pending, completed;
static request slot;
static size_t written;

/* Neither ESP-IDF errors nor an interrupted wait permit an early return
 * into a caller whose buffers could still be borrowed by the other task. */
static void wait_for_signal(SemaphoreHandle_t signal) {
  if (xSemaphoreTake(signal, portMAX_DELAY) != pdTRUE)
    abort();
}

static void notify(SemaphoreHandle_t signal) {
  if (xSemaphoreGive(signal) != pdTRUE)
    abort();
}

static void station_worker(void *arg) {
  (void)arg;
  load_records();
  notify(completed); /* Initialization barrier before either transport. */
  for (;;) {
    wait_for_signal(pending);
    written = atelier_run((const uint8_t *)slot.op, strlen(slot.op),
                          (const uint8_t *)slot.text.ptr, slot.text.len,
                          slot.usb, (uint8_t *)slot.reply, slot.capacity);
    slot = (request){0};
    notify(completed);
  }
}

static void start_station(void) {
  pending = xSemaphoreCreateBinary();
  completed = xSemaphoreCreateBinary();
  ESP_ERROR_CHECK(pending && completed ? ESP_OK : ESP_ERR_NO_MEM);
  BaseType_t created =
      xTaskCreate(station_worker, "station", 56 * 1024, NULL, 5, NULL);
  ESP_ERROR_CHECK(created == pdPASS ? ESP_OK : ESP_ERR_NO_MEM);
  wait_for_signal(completed);
}

/* Caller holds gate. Only dispatch provides a large USB snapshot buffer. */
static size_t exchange(request job) {
  slot = job;
  notify(pending);
  wait_for_signal(completed);
  return written;
}
