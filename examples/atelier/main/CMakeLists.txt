if(CMAKE_SCRIPT_MODE_FILE OR ATELIER_ENGINE STREQUAL "rust")
    set(station_source station_rust.c)
elseif(ATELIER_ENGINE STREQUAL "c")
    set(station_source station_c.c)
else()
    message(FATAL_ERROR "Choose c or rust with build.sh")
endif()
idf_component_register(SRCS ${station_source} EMBED_TXTFILES mobile.html
    PRIV_REQUIRES esp_driver_usb_serial_jtag esp_driver_tsens esp_driver_rmt esp_timer
                  esp_wifi esp_netif esp_http_server esp_http_client esp_event nvs_flash)
if(STATION_RGB)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STATION_RGB=1)
endif()
target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../../.."
    "${CMAKE_CURRENT_LIST_DIR}/../../../build/atelier")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror -Wvla -fno-strict-aliasing)

if(ATELIER_ENGINE STREQUAL "c")
    target_include_directories(${COMPONENT_LIB} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../../../../biscuit-c")
else()
    add_prebuilt_library(atelier_device "${CMAKE_CURRENT_LIST_DIR}/../../../firmware/target/riscv32imac-unknown-none-elf/release/libatelier_device.a")
    target_link_libraries(${COMPONENT_LIB} PRIVATE atelier_device)
endif()
