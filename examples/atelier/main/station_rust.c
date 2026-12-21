/* The USB and HTTP tasks share one locked station. Incoming data is kept
 * outside that lock until a complete request is available. */
#include "network.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "atelier_key.h"
#include "driver/temperature_sensor.h"
#include "driver/usb_serial_jtag.h"
#include "esp_event.h"
#include "esp_http_client.h"
#include "esp_http_server.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#if !defined(CONFIG_IDF_TARGET_ESP32C5) ||                                     \
    !defined(CONFIG_ESP_CONSOLE_SECONDARY_NONE)
#error "Use ESP32-C5 with dedicated USB Serial/JTAG"
#endif

#ifdef NDEBUG
#error "Keep initialization checks enabled"
#endif

#ifdef STATION_RGB
#include "pixel.h"
#endif

enum { TEXT = 2048, REPLY = 384, ACTIVITY_BYTES = 4096, BLOB = 1698 };
extern bool atelier_init(uint8_t, const uint8_t (*)[114], const uint8_t *, size_t);
extern size_t atelier_run(const uint8_t *, size_t, const uint8_t *, size_t,
                          bool, uint8_t *, size_t);

static SemaphoreHandle_t gate;
static temperature_sensor_handle_t sensor;
static nvs_handle_t store;
extern const char page[] asm("_binary_mobile_html_start");

uint64_t clock_us(void) {
  return (uint64_t)esp_timer_get_time();
}
unsigned stack_free(void) {
  return (unsigned)uxTaskGetStackHighWaterMark(NULL);
}
unsigned heap_free(void) {
  return (unsigned)esp_get_free_heap_size();
}
bool temperature(int *out) {
  float t = 0;
  if (temperature_sensor_get_celsius(sensor, &t) != ESP_OK ||
      !(t >= -40 && t <= 125))
    return false;
  *out = (int)(t * 10.0f);
  return true;
}

void indicator(uint8_t light_code) {
#ifdef STATION_RGB
  switch (light_code) {
  case 3: color(18, 0, 20); break;
  case 2: color(0, 0, 26); break;
  case 1: color(0, 16, 0); break;
  default: color(22, 0, 0); break;
  }
  clear_at = clock_us() + 1500000;
#else
  (void)light_code;
#endif
}

bool save_blob(const uint8_t *bytes, size_t n) {
  return n >= 2 && n <= BLOB &&
         nvs_set_blob(store, "records", bytes, n) == ESP_OK &&
         nvs_commit(store) == ESP_OK;
}

static void load_records(void) {
  ESP_ERROR_CHECK(nvs_flash_init_partition("atelier"));
  ESP_ERROR_CHECK(
      nvs_open_from_partition("atelier", "station", NVS_READWRITE, &store));
  uint8_t bytes[BLOB] = {0};
  size_t n = sizeof bytes;
  esp_err_t err = nvs_get_blob(store, "records", bytes, &n);
  if (err == ESP_ERR_NVS_NOT_FOUND) {
    bytes[0] = 1;
    bytes[1] = 0;
    n = 2;
  } else if (err != ESP_OK || n > sizeof bytes) {
    n = 0; /* Rust latches a storage fault. */
  }
  ESP_ERROR_CHECK(atelier_init(STATION_NAME[0], &root_keys, bytes, n)
                      ? ESP_OK : ESP_ERR_INVALID_STATE);
}

static bool public_op(const char *op) {
  return !strcmp(op, "read") || !strcmp(op, "record") || !strcmp(op, "open");
}

typedef struct {
  const char *ptr;
  size_t len;
} span;

#include "worker.h"

static size_t execute(const char *op, span text, bool usb, char *reply) {
  return exchange((request){op, text, usb, reply, REPLY});
}

static size_t submit(const char *op, span token_text, bool usb,
                     char *reply) {
  if (xSemaphoreTake(gate, pdMS_TO_TICKS(1000)) != pdTRUE)
    return 0;
  size_t n = execute(op, token_text, usb, reply);
  xSemaphoreGive(gate);
  return n;
}

/* Drop the transport copies of bearer data after dispatch. */
static void wipe(void *ptr, size_t len) {
  volatile uint8_t *buf = ptr;
  while (len--)
    *buf++ = 0;
}

static esp_err_t serve(httpd_req_t *req) {
  if (httpd_resp_set_hdr(req, "Cache-Control", "no-store") != ESP_OK ||
      httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer") != ESP_OK)
    return ESP_FAIL;
  if (req->method == HTTP_GET) {
    if (httpd_resp_set_type(req, "text/html; charset=utf-8") != ESP_OK)
      return ESP_FAIL;
    return httpd_resp_sendstr(req, page);
  }
  const char *op = req->uri + 1;
  char header[4];
  if (!public_op(op) || !req->content_len || req->content_len > TEXT ||
      httpd_req_get_hdr_value_str(req, "X-Atelier", header, sizeof header) !=
          ESP_OK ||
      strcmp(header, "1"))
    return ESP_FAIL;
  char text[TEXT], reply[REPLY] = {0};
  size_t n = 0;
  while (n < req->content_len) {
    int got = httpd_req_recv(req, text + n, req->content_len - n);
    if (got <= 0 || (size_t)got > req->content_len - n) {
      wipe(text, n);
      return ESP_FAIL;
    }
    n += (size_t)got;
  }
  n = submit(op, (span){text, n}, false, reply);
  wipe(text, req->content_len);
  if (!n || httpd_resp_set_type(req, "application/json") != ESP_OK)
    return ESP_FAIL;
  return httpd_resp_send(req, reply, (ssize_t)n);
}

static void start_ap(void) {
  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  ESP_ERROR_CHECK(esp_netif_create_default_wifi_ap() ? ESP_OK : ESP_ERR_NO_MEM);
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  cfg.nvs_enable = 0;
  ESP_ERROR_CHECK(esp_wifi_init(&cfg));
  ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
  wifi_config_t ap = {.ap = {.ssid = NETWORK,
                             .password = PASSWORD,
                             .authmode = WIFI_AUTH_WPA2_PSK,
                             .max_connection = 3}};
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
  ESP_ERROR_CHECK(esp_wifi_start());
  httpd_config_t config = HTTPD_DEFAULT_CONFIG();
  config.stack_size = 12288;
  config.recv_wait_timeout = 3;
  config.send_wait_timeout = 3;
  config.lru_purge_enable = true;
  httpd_handle_t http;
  ESP_ERROR_CHECK(httpd_start(&http, &config));
  const char *paths[] = {"/", "/read", "/record", "/open"};
  for (size_t i = 0; i < 4; i++) {
    httpd_uri_t route = {
        .uri = paths[i], .method = i ? HTTP_POST : HTTP_GET, .handler = serve};
    ESP_ERROR_CHECK(httpd_register_uri_handler(http, &route));
  }
}

/* USB diagnostic. Exercise the same HTTP handler without switching the
 * developer's laptop to the test network. Only a read is possible here. */
static size_t loop_read(const char *text, char *reply) {
  const esp_http_client_config_t config = {.url = "http://127.0.0.1/read",
                                           .timeout_ms = 5000,
                                           .method = HTTP_METHOD_POST,
                                           .disable_auto_redirect = true};
  esp_http_client_handle_t c = esp_http_client_init(&config);
  if (!c)
    return 0;
  size_t n = 0;
  int len = (int)strlen(text);
  if (esp_http_client_set_header(c, "X-Atelier", "1") == ESP_OK &&
      esp_http_client_open(c, len) == ESP_OK &&
      esp_http_client_write(c, text, len) == len) {
    int64_t size = esp_http_client_fetch_headers(c);
    if (esp_http_client_get_status_code(c) == 200 && size > 0 && size < REPLY &&
        esp_http_client_read_response(c, reply, (int)size) == size)
      n = (size_t)size;
  }
  esp_http_client_cleanup(c);
  return n;
}

static void dispatch(char *line, size_t used) {
  if (used < 14 || strncmp(line, "A1 ", 3) || line[11] != ' ')
    return;
  for (size_t i = 3; i < 11; i++)
    if (!strchr("0123456789abcdef", line[i]))
      return;
  char *op = line + 12;
  char *text = strchr(op, ' ');
  if (!text)
    return;
  *text++ = 0;
  size_t len = strlen(text);
  if (len > TEXT)
    return;
  /* Only the serial task owns this buffer. HTTP keeps its small reply. */
  static char frame[12 + ACTIVITY_BYTES + 1];
  memcpy(frame, line, 12);
  size_t n;
  if (!strcmp(op, "activity") && !len) {
    if (xSemaphoreTake(gate, pdMS_TO_TICKS(1000)) != pdTRUE)
      return;
    n = exchange((request){op, {text, len}, true, frame + 12, ACTIVITY_BYTES});
    xSemaphoreGive(gate);
  } else if (!strcmp(op, "loop")) {
    n = loop_read(text, frame + 12);
  } else {
    n = submit(op, (span){text, len}, true, frame + 12);
  }
  if (!n)
    return;
  frame[12 + n] = '\n';
  size_t total = 13 + n;
  for (size_t i = 0; i < total;) {
    size_t chunk = total - i > 256 ? 256 : total - i;
    int sent =
        usb_serial_jtag_write_bytes(frame + i, chunk, pdMS_TO_TICKS(250));
    if (sent <= 0 || (size_t)sent > chunk)
      break;
    i += (size_t)sent;
  }
}

static void consume(uint8_t c) {
  static char line[TEXT + 32];
  static size_t used;
  static bool discard;
  if (c == '\n') {
    if (!discard && used) {
      line[used] = 0;
      dispatch(line, used);
    }
    wipe(line, used);
    used = 0;
    discard = false;
  } else if (c < 32 || c > 126 || used == sizeof line - 1)
    discard = true;
  else if (!discard)
    line[used++] = (char)c;
}

void app_main(void) {
  gate = xSemaphoreCreateMutex();
  ESP_ERROR_CHECK(gate ? ESP_OK : ESP_ERR_NO_MEM);
#ifdef STATION_RGB
  setup_light();
#endif
  temperature_sensor_config_t config =
      TEMPERATURE_SENSOR_CONFIG_DEFAULT(10, 80);
  ESP_ERROR_CHECK(temperature_sensor_install(&config, &sensor));
  ESP_ERROR_CHECK(temperature_sensor_enable(sensor));
  start_station();
  start_ap();
  usb_serial_jtag_driver_config_t usb = {.rx_buffer_size = 4096,
                                         .tx_buffer_size = 1024};
  ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&usb));
  for (;;) {
    uint8_t buf[128];
    int n = usb_serial_jtag_read_bytes(buf, sizeof buf, pdMS_TO_TICKS(100));
    for (int i = 0; i < n; ++i)
      consume(buf[i]);
    wipe(buf, sizeof buf);
#ifdef STATION_RGB
    if (xSemaphoreTake(gate, 0) == pdTRUE) {
      if (clear_at && clock_us() >= clear_at) {
        color(0, 0, 0);
        clear_at = 0;
      }
      xSemaphoreGive(gate);
    }
#endif
  }
}
