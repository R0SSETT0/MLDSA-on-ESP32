// energy_rsa7680_sign.c
// RSA-PSS 7680 bits + energia média (modelo do fluxograma)
//
//  - KEYGEN + SIGN + VERIFY em TODAS as iterações.
//  - Duas tasks: task_ina(Core 0) e bench_task(Core 1).
//  - Fases: PHASE_IDLE, PHASE_BENCH, PHASE_NEUTRAL.
//  - Saída única:
//    ENERGY,P_idle_mW,P_bench_mW,delta_mW,dt_ms,E_total_mJ,E_per_iter_uJ

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <stdbool.h>
#include <math.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"

#include "esp_err.h"
#include "esp_timer.h"
#include "esp_cpu.h"
#include "esp_pm.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "esp_spiffs.h"
#include "esp_vfs.h"

#include "driver/i2c.h"
#include "driver/gpio.h"

#include "ina.h"

// mbedTLS (RSA)
#include "mbedtls/rsa.h"
#include "mbedtls/md.h"
#include "mbedtls/hmac_drbg.h"

#include "coins_rsa.h"

// =====================================================
// Parâmetros gerais
// =====================================================

#define N_ITERS              7
#define WARMUP               0
#define BENCH_START_DELAY_MS 1000

#ifndef INA219_I2C_ADDR
#define INA219_I2C_ADDR 0x40
#endif

#define INA_TASK_STACK   (4096)
#define INA_TASK_PRIO    (4)
#define INA_TASK_CORE    (0)

#define BENCH_TASK_STACK (65536)
#define BENCH_TASK_PRIO  (5)
#define BENCH_TASK_CORE  (1)

#define WIFI_SSID "WIFI"
#define WIFI_PASS "WIFI_PASS"
#define CSV_PATH "/spiffs/rsa7680_energy.csv"
#ifndef STATUS_LED_GPIO
#define STATUS_LED_GPIO GPIO_NUM_2
#endif

static const char *TAG = "ENERGY_RSA";

// =====================================================
// Parâmetros RSA
// =====================================================

#define RSA_KEY_SIZE   7680
#define RSA_EXPONENT   65537
#define SECRET_SIZE    32

#if defined(MBEDTLS_MPI_MAX_SIZE) && (MBEDTLS_MPI_MAX_SIZE < 960)
#error "MBEDTLS_MPI_MAX_SIZE muito pequeno p/ RSA-7680."
#endif

#if defined(MBEDTLS_MPI_MAX_BITS) && (MBEDTLS_MPI_MAX_BITS < 7680)
#error "MBEDTLS_MPI_MAX_BITS muito pequeno p/ RSA-7680."
#endif

#ifndef MBEDTLS_GENPRIME
#define MBEDTLS_GENPRIME
#endif

#ifndef RSA_SEED_BYTES
#define RSA_SEED_BYTES 32
#endif

#ifndef RSA_SEED_COUNT
#define RSA_SEED_COUNT 1000
#endif

#define RSA_MAX_LEN 1024

// =====================================================
// Fases de energia
// =====================================================

typedef enum {
    PHASE_IDLE    = 0,
    PHASE_BENCH   = 1,
    PHASE_NEUTRAL = 2
} phase_t;

static volatile phase_t g_phase = PHASE_IDLE;

// =====================================================
// Acumulador
// =====================================================

typedef struct {
    uint64_t idle_sum_mw;
    uint64_t idle_sum_mv;
    uint64_t idle_sum_ma;
    uint32_t idle_n;

    uint64_t bench_sum_mw;
    uint64_t bench_sum_mv;
    uint64_t bench_sum_ma;
    uint32_t bench_n;
} energy_acc_t;

static volatile energy_acc_t g_acc = {0};

static volatile uint64_t g_bench_t0_us = 0;
static volatile uint64_t g_bench_t1_us = 0;

static volatile bool g_ina_ok = false;

static uint32_t g_iter_us[N_ITERS];
static uint8_t g_iter_ok[N_ITERS];

#define WIFI_CONNECTED_BIT BIT0
static EventGroupHandle_t s_wifi_event_group;
static char s_ip_str[16] = "0.0.0.0";

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        esp_wifi_connect();
        ESP_LOGW(TAG, "Wi-Fi desconectado, reconectando...");
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)event_data;
        snprintf(s_ip_str, sizeof(s_ip_str), IPSTR, IP2STR(&event->ip_info.ip));
        ESP_LOGI(TAG, "Wi-Fi conectado. IP: %s", s_ip_str);
        xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init_sta(void)
{
    s_wifi_event_group = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                               wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                               wifi_event_handler, NULL));

    wifi_config_t wifi_config = {0};
    strlcpy((char *)wifi_config.sta.ssid, WIFI_SSID,
            sizeof(wifi_config.sta.ssid));
    strlcpy((char *)wifi_config.sta.password, WIFI_PASS,
            sizeof(wifi_config.sta.password));
    wifi_config.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
    xEventGroupWaitBits(s_wifi_event_group, WIFI_CONNECTED_BIT,
                        pdFALSE, pdFALSE, portMAX_DELAY);
}

static esp_err_t csv_get_handler(httpd_req_t *req)
{
    FILE *f = fopen(CSV_PATH, "r");
    if (!f) {
        httpd_resp_send_404(req);
        return ESP_FAIL;
    }

    httpd_resp_set_type(req, "text/csv");
    httpd_resp_set_hdr(req, "Content-Disposition",
                       "attachment; filename=\"rsa7680_energy.csv\"");
    char buf[512];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        if (httpd_resp_send_chunk(req, buf, n) != ESP_OK) {
            fclose(f);
            httpd_resp_send_chunk(req, NULL, 0);
            return ESP_FAIL;
        }
    }
    fclose(f);
    httpd_resp_send_chunk(req, NULL, 0);
    return ESP_OK;
}

static httpd_handle_t start_file_server(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    httpd_handle_t server = NULL;
    if (httpd_start(&server, &config) != ESP_OK) {
        ESP_LOGE(TAG, "Falha ao iniciar servidor HTTP");
        return NULL;
    }

    httpd_uri_t csv_uri = {
        .uri = "/rsa7680_energy.csv",
        .method = HTTP_GET,
        .handler = csv_get_handler,
        .user_ctx = NULL
    };
    ESP_ERROR_CHECK(httpd_register_uri_handler(server, &csv_uri));
    ESP_LOGI(TAG, "CSV disponivel em http://%s%s", s_ip_str, csv_uri.uri);
    return server;
}

static void init_spiffs(void)
{
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/spiffs",
        .partition_label = "spiffs",
        .max_files = 4,
        .format_if_mount_failed = true
    };
    ESP_ERROR_CHECK(esp_vfs_spiffs_register(&conf));
}

static esp_err_t write_energy_csv(double idle_power_mw,
                                  double bus_voltage_mv,
                                  double current_ma,
                                  double bench_power_mw,
                                  double net_power_mw)
{
    FILE *f = fopen(CSV_PATH, "w");
    if (!f) {
        ESP_LOGE(TAG, "Falha ao abrir CSV para escrita: %s", CSV_PATH);
        return ESP_FAIL;
    }

    fprintf(f, "algorithm,iteration,input_index,ina_samples,avg_bus_voltage_mV,"
               "avg_current_mA,idle_power_mW,bench_power_mW,net_power_mW,"
               "iteration_us,iteration_energy_est_uJ,cycle_ok\n");
    for (int i = 0; i < N_ITERS; i++) {
        const double energy_uj = net_power_mw * g_iter_us[i] / 1000.0;
        fprintf(f, "RSA-PSS-%d,%d,%d,%" PRIu32 ",%.3f,%.3f,%.3f,%.3f,%.3f,"
                   "%" PRIu32 ",%.6f,%u\n",
                RSA_KEY_SIZE, i + 1, i % RSA_SEED_COUNT, g_acc.bench_n,
                bus_voltage_mv, current_ma, idle_power_mw, bench_power_mw,
                net_power_mw, g_iter_us[i], energy_uj,
                (unsigned)g_iter_ok[i]);
    }

    fclose(f);
    ESP_LOGI(TAG, "CSV gravado em %s", CSV_PATH);
    return ESP_OK;
}

// =====================================================
// INA TASK
// =====================================================

static void ina_task(void *arg)
{
    ina219_t dev;

    ina219_cfg_t cfg = {
        .port           = I2C_NUM_0,
        .sda_io         = GPIO_NUM_21,
        .scl_io         = GPIO_NUM_22,
        .clk_hz         = 100000,
        .i2c_addr       = INA219_I2C_ADDR,
        .shunt_ohms     = 0.100f,
        .max_current_A  = 0.5f,
        .install_driver = true
    };

    if (ina219_init(&dev, &cfg) != ESP_OK) {
        g_ina_ok = false;
        vTaskDelete(NULL);
        return;
    }

    g_ina_ok = true;

    ina219_set_config(&dev);

    const int INA_PERIOD_MS = 10;

    TickType_t period = pdMS_TO_TICKS(INA_PERIOD_MS);

    if (period == 0)
        period = 1;

    TickType_t last = xTaskGetTickCount();

    for (;;) {

        int32_t mv = 0;
        int32_t ma = 0;
        int32_t mw = 0;

        if (ina219_read_bus_voltage_mv(&dev, &mv) == ESP_OK &&
            ina219_read_current_ma(&dev, &ma) == ESP_OK &&
            ina219_read_power_mw(&dev, &mw) == ESP_OK)
        {
            phase_t ph = g_phase;

            if (ph == PHASE_IDLE) {

                g_acc.idle_sum_mw += (uint64_t) mw;
                g_acc.idle_sum_mv += (uint64_t) mv;
                g_acc.idle_sum_ma += (uint64_t) ma;
                g_acc.idle_n++;

            } else if (ph == PHASE_BENCH) {

                g_acc.bench_sum_mw += (uint64_t) mw;
                g_acc.bench_sum_mv += (uint64_t) mv;
                g_acc.bench_sum_ma += (uint64_t) ma;
                g_acc.bench_n++;
            }
        }

        vTaskDelayUntil(&last, period);
    }
}

// =====================================================
// Guard RTC
// =====================================================

typedef struct {
    uint32_t magic;
    bool done;
} rtc_guard_t;

#define GUARD_MAGIC 0xEC0DEC01u

static RTC_NOINIT_ATTR rtc_guard_t g_guard;

static void guard_init_on_boot(void)
{
    esp_reset_reason_t rr = esp_reset_reason();

    if (rr == ESP_RST_POWERON ||
        rr == ESP_RST_EXT ||
        rr == ESP_RST_BROWNOUT ||
        g_guard.magic != GUARD_MAGIC)
    {
        g_guard.magic = GUARD_MAGIC;
        g_guard.done = false;
    }
}

// =====================================================
// RNG FIXO
// =====================================================

static inline int rng_fixed(
    void *p_rng,
    unsigned char *buf,
    size_t len)
{
    return mbedtls_hmac_drbg_random(
        (mbedtls_hmac_drbg_context *) p_rng,
        buf,
        len
    );
}

// =====================================================
// RSA ITER
// =====================================================

static int rsa_iter(int iter)
{
    mbedtls_rsa_context ctx;
    mbedtls_hmac_drbg_context drbg;

    const mbedtls_md_info_t *md =
        mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);

    const unsigned char *seed =
        SEED[iter % RSA_SEED_COUNT];

    mbedtls_rsa_init(&ctx);

    // RSA-PSS + SHA256
    mbedtls_rsa_set_padding(
        &ctx,
        MBEDTLS_RSA_PKCS_V21,
        MBEDTLS_MD_SHA256
    );

    mbedtls_hmac_drbg_init(&drbg);

    mbedtls_hmac_drbg_seed_buf(
        &drbg,
        md,
        seed,
        RSA_SEED_BYTES
    );

    mbedtls_hmac_drbg_set_reseed_interval(
        &drbg,
        0x7fffffff
    );

    // =================================================
    // KEYGEN
    // =================================================

    int ret = mbedtls_rsa_gen_key(
        &ctx,
        rng_fixed,
        &drbg,
        RSA_KEY_SIZE,
        RSA_EXPONENT
    );

    if (ret != 0)
        goto cleanup;

    size_t klen = mbedtls_rsa_get_len(&ctx);

    if (klen > RSA_MAX_LEN) {
        ret = -1;
        goto cleanup;
    }

    // =================================================
    // HASH
    // =================================================

    unsigned char hash[32];

    int msg_idx = iter % RSA_SEED_COUNT;

    ret = mbedtls_md(
        md,
        input[msg_idx],
        SECRET_SIZE,
        hash
    );

    if (ret != 0)
        goto cleanup;

    // =================================================
    // SIGN
    // =================================================

    unsigned char sig[RSA_MAX_LEN];

    ret = mbedtls_rsa_rsassa_pss_sign(
        &ctx,
        rng_fixed,
        &drbg,
        MBEDTLS_MD_SHA256,
        32,
        hash,
        sig
    );

    if (ret != 0)
        goto cleanup;

    // =================================================
    // VERIFY
    // =================================================

    ret = mbedtls_rsa_rsassa_pss_verify(
        &ctx,
        MBEDTLS_MD_SHA256,
        32,
        hash,
        sig
    );

    if (ret != 0)
        goto cleanup;

cleanup:
    mbedtls_hmac_drbg_free(&drbg);
    mbedtls_rsa_free(&ctx);
    return ret;
}

// =====================================================
// BENCH TASK
// =====================================================

static void bench_task(void *arg)
{
    bool csv_ready = false;

    if (g_guard.done) {

        for (;;)
            vTaskDelay(portMAX_DELAY);
    }

#if CONFIG_PM_ENABLE

    esp_pm_lock_handle_t lock_cpu = NULL;
    esp_pm_lock_handle_t lock_ls  = NULL;

    esp_pm_lock_create(
        ESP_PM_CPU_FREQ_MAX,
        0,
        "bench",
        &lock_cpu
    );

    esp_pm_lock_create(
        ESP_PM_NO_LIGHT_SLEEP,
        0,
        "bench",
        &lock_ls
    );

    if (lock_cpu)
        esp_pm_lock_acquire(lock_cpu);

    if (lock_ls)
        esp_pm_lock_acquire(lock_ls);

#endif

    // =================================================
    // IDLE
    // =================================================

    g_phase = PHASE_IDLE;

    vTaskDelay(pdMS_TO_TICKS(BENCH_START_DELAY_MS));

    // =================================================
    // WARMUP
    // =================================================

    g_phase = PHASE_NEUTRAL;

    for (int i = 0; i < WARMUP; i++) {

        (void)rsa_iter(i);

        vTaskDelay(0);
    }

    // =================================================
    // BENCH
    // =================================================

    g_bench_t0_us = esp_timer_get_time();

    g_phase = PHASE_BENCH;

    for (int i = 0; i < N_ITERS; i++) {

        uint64_t iter_start_us = esp_timer_get_time();
        int iter_ret = rsa_iter(i);
        g_iter_us[i] = (uint32_t)(esp_timer_get_time() - iter_start_us);
        g_iter_ok[i] = (iter_ret == 0);

        vTaskDelay(0);
    }

    g_bench_t1_us = esp_timer_get_time();

    g_phase = PHASE_NEUTRAL;

    vTaskDelay(pdMS_TO_TICKS(20));

    // =================================================
    // RESULTADOS
    // =================================================

    double P_idle_mW = NAN;
    double P_bench_mW = NAN;
    double dP_mW = NAN;
    double V_bench_mV = NAN;
    double I_bench_mA = NAN;

    if (g_ina_ok && g_acc.idle_n > 0 && g_acc.bench_n > 0) {
        P_idle_mW = (double)g_acc.idle_sum_mw / (double)g_acc.idle_n;
        P_bench_mW = (double)g_acc.bench_sum_mw / (double)g_acc.bench_n;
        dP_mW = P_bench_mW - P_idle_mW;
        V_bench_mV = (double)g_acc.bench_sum_mv / (double)g_acc.bench_n;
        I_bench_mA = (double)g_acc.bench_sum_ma / (double)g_acc.bench_n;
    }

    if (!g_ina_ok || g_acc.bench_n == 0) {
        printf("ENERGY,NaN,NaN,NaN,NaN,NaN,NaN\n");
        fflush(stdout);
    } else {
        double dt_ms =
            (double)(g_bench_t1_us - g_bench_t0_us)
            / 1000.0;

        double E_total_uJ =
            dP_mW * dt_ms;

        double E_total_mJ =
            E_total_uJ / 1000.0;

        double E_per_uJ =
            (N_ITERS ?
             E_total_uJ / (double) N_ITERS :
             0.0);

        printf(
            "ENERGY,%.3f,%.3f,%.3f,%.3f,%.6f,%.6f\n",
            P_idle_mW,
            P_bench_mW,
            dP_mW,
            dt_ms,
            E_total_mJ,
            E_per_uJ
        );

        fflush(stdout);
    }

    if (write_energy_csv(P_idle_mW, V_bench_mV, I_bench_mA,
                         P_bench_mW, dP_mW) == ESP_OK) {
        csv_ready = true;
    }

#if CONFIG_PM_ENABLE

    if (lock_ls) {

        esp_pm_lock_release(lock_ls);
        esp_pm_lock_delete(lock_ls);
    }

    if (lock_cpu) {

        esp_pm_lock_release(lock_cpu);
        esp_pm_lock_delete(lock_cpu);
    }

#endif

    if (csv_ready) {
        wifi_init_sta();
        if (start_file_server() != NULL) {
            gpio_set_level(STATUS_LED_GPIO, 1);
        }
    }

    g_guard.done = true;

    for (;;)
        vTaskDelay(pdMS_TO_TICKS(1000));
}

// =====================================================
// APP MAIN
// =====================================================

void app_main(void)
{
    gpio_reset_pin(STATUS_LED_GPIO);
    ESP_ERROR_CHECK(gpio_set_direction(STATUS_LED_GPIO, GPIO_MODE_OUTPUT));
    ESP_ERROR_CHECK(gpio_set_level(STATUS_LED_GPIO, 0));

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
        ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    init_spiffs();

    guard_init_on_boot();

    xTaskCreatePinnedToCore(
        ina_task,
        "ina_stream",
        INA_TASK_STACK,
        NULL,
        INA_TASK_PRIO,
        NULL,
        INA_TASK_CORE
    );

    xTaskCreatePinnedToCore(
        bench_task,
        "rsa7680_sign_bench",
        BENCH_TASK_STACK,
        NULL,
        BENCH_TASK_PRIO,
        NULL,
        BENCH_TASK_CORE
    );

    for (;;)
        vTaskDelay(portMAX_DELAY);
}