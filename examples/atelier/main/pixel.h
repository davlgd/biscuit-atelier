#include "driver/rmt_tx.h"

/* Optional single RGB pixel on GPIO27. The caller serializes access.
 * The static payload stays valid if a transmission times out. In that case
 * disable further submissions and leave the reported decision authoritative. */
static rmt_channel_handle_t light;
static rmt_encoder_handle_t encoder;
static bool enabled;
static uint64_t clear_at;

static void color(uint8_t red, uint8_t green, uint8_t blue) {
  static uint8_t pixel[3];
  if (!enabled)
    return;
  pixel[0] = red;
  pixel[1] = green;
  pixel[2] = blue;
  const rmt_transmit_config_t tx = {.loop_count = 0};
  if (rmt_transmit(light, encoder, pixel, sizeof pixel, &tx) != ESP_OK ||
      rmt_tx_wait_all_done(light, 100) != ESP_OK) {
    enabled = false;
  }
}

static void setup_light(void) {
  const rmt_tx_channel_config_t tx = {.gpio_num = GPIO_NUM_27,
                                      .clk_src = RMT_CLK_SRC_DEFAULT,
                                      .resolution_hz = 10000000,
                                      .mem_block_symbols = 48,
                                      .trans_queue_depth = 1};
  const rmt_bytes_encoder_config_t bits = {
      .bit0 = {.level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9},
      .bit1 = {.level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3},
      .flags.msb_first = 1};
  ESP_ERROR_CHECK(rmt_new_tx_channel(&tx, &light));
  ESP_ERROR_CHECK(rmt_new_bytes_encoder(&bits, &encoder));
  ESP_ERROR_CHECK(rmt_enable(light));
  enabled = true;
  color(0, 0, 0);
}
