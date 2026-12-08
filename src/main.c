/*
 * This file is part of the Pico Keys SDK distribution (https://github.com/polhenarejos/pico-keys-sdk).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "picokeys.h"
#include "button.h"
#include <stdio.h>
#if !defined(ENABLE_EMULATION)
#include "tusb.h"
#endif
#if defined(ENABLE_EMULATION)
#include "emulation.h"
#elif defined(ESP_PLATFORM)
#include "driver/gpio.h"
#include "rom/gpio.h"
#include "tinyusb.h"
#elif defined(PICO_PLATFORM)
#include "bsp/board.h"
#include "hardware/structs/ioqspi.h"
#include "pico/stdio.h"
#endif

#include "random.h"
#include "hwrng.h"
#include "apdu.h"
#include "usb.h"
#include "flash.h"
#include "otp.h"
#include "led/led.h"
#include "pico_time.h"
#include "serial.h"
#include "mbedtls/sha256.h"
#if defined(MBEDTLS_MAJOR_VERSION) && MBEDTLS_MAJOR_VERSION >= 4
#include "psa/crypto.h"
#endif

extern int rescue_migrate_keydev(void);
#ifdef ESP_PLATFORM
extern void rescue_cache_flash_info(void);
#endif

app_t apps[16];
uint8_t num_apps = 0;

app_t *current_app = NULL;

const uint8_t *ccid_atr = NULL;

bool app_exists(const_byte_array_t aid) {
    for (int a = 0; a < num_apps; a++) {
        if (aid.len >= apps[a].aid[0] && !memcmp(apps[a].aid + 1, aid.data, apps[a].aid[0])) {
            return true;
        }
    }
    return false;
}

int register_app(int (*select_aid)(app_t *, uint8_t), const uint8_t *aid) {
    if (app_exists(CONST_BYTE_ARRAY(aid + 1, aid[0]))) {
        return 1;
    }
    if (num_apps < sizeof(apps) / sizeof(app_t)) {
        apps[num_apps].select_aid = select_aid;
        apps[num_apps].aid = aid;
        num_apps++;
        return 1;
    }
    return 0;
}

int select_app(const_byte_array_t aid) {
    if (current_app && current_app->aid && (current_app->aid + 1 == aid.data || (aid.len >= current_app->aid[0] && !memcmp(current_app->aid + 1, aid.data, current_app->aid[0])))) {
        current_app->select_aid(current_app, 0);
        return PICOKEYS_OK;
    }
    for (int a = 0; a < num_apps; a++) {
        if (aid.len >= apps[a].aid[0] && !memcmp(apps[a].aid + 1, aid.data, apps[a].aid[0])) {
            if (current_app) {
                if (current_app->aid && aid.len >= current_app->aid[0] && !memcmp(current_app->aid + 1, aid.data, current_app->aid[0])) {
                    current_app->select_aid(current_app, 1);
                    return PICOKEYS_OK;
                }
                if (current_app->unload) {
                    current_app->unload();
                }
            }
            current_app = &apps[a];
            if (current_app->select_aid(current_app, 1) == PICOKEYS_OK) {
                return PICOKEYS_OK;
            }
        }
    }
    return PICOKEYS_ERR_FILE_NOT_FOUND;
}


WEAK int picokey_init(void) {
    return 0;
}

void execute_tasks(void);
void execute_tasks(void) {
#if !defined(ENABLE_EMULATION) && !defined(ESP_PLATFORM)
    tud_task(); // tinyusb device task
#endif
#ifdef USB_ITF_LWIP
#if !defined(ENABLE_EMULATION)
    service_traffic();
#endif
    rest_task();
#endif
    usb_task();
    led_blinking_task();
#ifdef ENABLE_LVGL_UI
    platform_ui_task();
#endif
}

static void core0_loop(void *arg) {
    (void)arg;
#if defined(ESP_PLATFORM) && defined(USB_ITF_LWIP)
    if (ITF_LWIP_TOTAL > 0) {
        lwip_itf_init();
    }
#endif
    while (1) {
        execute_tasks();
        hwrng_task();
        flash_task();
        button_task();
#ifdef PICO_PLATFORM
        // Avoid a pure busy loop on core0; gives the system a scheduling hint.
        tight_loop_contents();
#endif
#ifdef ESP_PLATFORM
        vTaskDelay(pdMS_TO_TICKS(10));
#endif
    }
}

#ifdef ESP_PLATFORM
extern tinyusb_config_t tusb_cfg;
extern const uint8_t desc_config[];
#if (TUD_OPT_HIGH_SPEED)
extern const uint8_t desc_config_hs[];
extern const tusb_desc_device_qualifier_t desc_qualifier;
#endif
extern char *string_desc_arr[];
extern char *string_desc_itf[];
TaskHandle_t hcore0 = NULL, hcore1 = NULL;
#endif

/*
 * Bring up the whole Pico Keys / FIDO stack. Split from app_main() so a host
 * firmware (e.g. SakuraPod) can embed it next to its own app_main without a
 * duplicate entry point: the standalone build provides a thin app_main() that
 * just calls this.
 */
int picokeys_start(void) {
#ifdef MBEDTLS_MAJOR_VERSION
    /* The mbedtls4_compat shim routes HKDF / ChaCha20-Poly1305 / ECDH through
     * PSA Crypto; PSA needs one explicit init before first use. */
    psa_crypto_init();
#endif
    serial_init();

#ifndef ENABLE_EMULATION
#ifdef PICO_PLATFORM
    board_init();
    stdio_init_all();
#endif

#else
    emul_init("127.0.0.1", 35963);
#endif

    random_init();

    otp_init();

    low_flash_init();

    file_scan_flash();

#ifdef ESP_PLATFORM
    rescue_cache_flash_info();
#endif
    if (rescue_migrate_keydev() != PICOKEYS_OK) {
        printf("Device attestation key migration failed\n");
    }

    init_rtc();

#ifndef ENABLE_EMULATION
    phy_init();
#endif

    led_init();

    usb_init();

#ifndef ENABLE_EMULATION
#ifdef ESP_PLATFORM
#ifndef PICOKEYS_EMBEDDED
    esp_rom_gpio_pad_select_gpio(BOOT_PIN);
    gpio_set_direction(BOOT_PIN, GPIO_MODE_INPUT);
    gpio_pulldown_dis(BOOT_PIN);
#endif

    tusb_cfg.string_descriptor[3] = pico_serial_str;
    if (phy_data.usb_product_present) {
        tusb_cfg.string_descriptor[2] = phy_data.usb_product;
    }
    static char tmps[5][32];
    const int max_desc_slots = 8 - 6;
    const int itf_desc_count = ITF_TOTAL < max_desc_slots ? ITF_TOTAL : max_desc_slots;
    for (int i = 0; i < itf_desc_count; i++) {
        strlcpy(tmps[i], tusb_cfg.string_descriptor[2], sizeof(tmps[0]));
        strlcat(tmps[i], " ", sizeof(tmps[0]));
        strlcat(tmps[i], string_desc_itf[i], sizeof(tmps[0]));
        tusb_cfg.string_descriptor[i+6] = tmps[i];
    }
    tusb_cfg.string_descriptor_count = 6 + itf_desc_count;
#if (TUD_OPT_HIGH_SPEED)
    tusb_cfg.fs_configuration_descriptor = desc_config;
    tusb_cfg.hs_configuration_descriptor = desc_config_hs;
    tusb_cfg.qualifier_descriptor = &desc_qualifier;
#else
    tusb_cfg.configuration_descriptor = desc_config;
#endif

    esp_err_t usb_err = tinyusb_driver_install(&tusb_cfg);
    if (usb_err != ESP_OK) {
        printf("tinyusb_driver_install failed: %d\n", (int)usb_err);
        return -1;
    }
#else
    tusb_init();
#endif
#endif

#ifndef ENABLE_EMULATION
    picokey_init();
#endif

#ifdef ESP_PLATFORM
#ifdef PICOKEYS_EMBEDDED
    const uint32_t core0_stack = 8192;
#else
    const uint32_t core0_stack = 4096 * ITF_TOTAL * 2;
#endif
    if (xTaskCreatePinnedToCore(core0_loop, "core0", core0_stack, NULL, CONFIG_TINYUSB_TASK_PRIORITY - 1, &hcore0, ESP32_CORE0) != pdPASS) {
        printf("Failed to create picokeys core0 task (stack=%u)\n", (unsigned)core0_stack);
        return -1;
    }
#else
    core0_loop(NULL);
#endif

    return 0;
}

#ifdef ESP_PLATFORM
/*
 * Restart the FIDO stack in place, without re-running the (non-idempotent)
 * picokeys_start(): the mbedTLS/PSA init, flash mmap, tinyusb driver install
 * and core0 task are created exactly once at boot and stay valid.
 *
 * What is reset is everything a "freshly plugged key" would not carry over:
 *  - the possibly-wedged card worker task and its queues,
 *  - CTAP HID channel/session state (lock, reassembly, tx offsets),
 *  - CCID transport/status,
 *  - APDU chaining state,
 *  - user-presence/button state.
 *
 * The USB device is then soft-disconnected and reconnected so the host
 * re-enumerates the key and sends CTAPHID_INIT, whose handler calls init_fido()
 * to rebuild the credential/app state -- exactly the cold-boot path. Persisted
 * keys in part0 are untouched.
 *
 * Must be called from a normal task (not the card worker, not core0_loop).
 */
int picokeys_restart(void) {
    extern void hid_soft_reset(void);
#ifdef USB_ITF_CCID
    extern void ccid_soft_reset(void);
#endif

    /* 1. Detach from the host first so it stops feeding new HID/CCID frames
     *    while we tear state down. The host will re-enumerate on reconnect. */
    tud_disconnect();
    vTaskDelay(pdMS_TO_TICKS(100));

    /* 2. Drop the card worker and all in-flight USB/card transactions. */
    usb_card_force_stop();

    /* 3. Reset each transport layer's session state. */
    hid_soft_reset();
#ifdef USB_ITF_CCID
    ccid_soft_reset();
#endif
    apdu_soft_reset();
    button_soft_reset();
    current_app = NULL;
    led_set_mode(MODE_NOT_MOUNTED);

    /* 4. Re-attach: the host issues a fresh SET_CONFIGURATION/CTAPHID_INIT,
     *    whose handler calls init_fido() -- exactly the cold-boot path. We
     *    deliberately do NOT call init_fido() here to avoid racing that INIT. */
    tud_connect();
    vTaskDelay(pdMS_TO_TICKS(100));

    return 0;
}
#endif

#ifndef PICOKEYS_EMBEDDED
/*
 * Standalone entry point. When embedding into a host firmware, define
 * PICOKEYS_EMBEDDED so this is skipped and the host calls picokeys_start().
 */
#ifdef ESP_PLATFORM
void app_main(void) {
    picokeys_start();
}
#else
int main(void) {
    return picokeys_start();
}
#endif
#endif /* PICOKEYS_EMBEDDED */
