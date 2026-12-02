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

// ===== ML-DSA =====
// Altere MLD_CONFIG_PARAMETER_SET para mudar o nível de segurança:
//   44 → ML-DSA-44 (128 bits)
//   65 → ML-DSA-65 (192 bits)
//   87 → ML-DSA-87 (256 bits)
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#include "coins.h"  // COINS_KEYPAIR[1000][64], COINS_ENC[1000][32]

#define N_ITERS              30
#define WARMUP               0
#define BENCH_START_DELAY_MS 1000

#define WIFI_SSID "WIFI"
#define WIFI_PASS "WIFI_PASS"
#define CSV_PATH "/spiffs/mldsa87_energy.csv"
#ifndef STATUS_LED_GPIO
#define STATUS_LED_GPIO GPIO_NUM_2
#endif

static const char *TAG = "ENERGY_MLDSA";

#ifndef INA219_I2C_ADDR
#define INA219_I2C_ADDR 0x40
#endif

#define INA_TASK_STACK   (4096)
#define INA_TASK_PRIO    (4)
#define INA_TASK_CORE    (0)

// Stack da bench task em BYTES — ML-DSA-87 exige ~128 KB
// (buffers pk/sk/sig são alocados no heap, mas a implementação
//  usa stack internamente durante keypair/sign/verify)
#define BENCH_TASK_STACK (128 * 1024)
#define BENCH_TASK_PRIO  (5)
#define BENCH_TASK_CORE  (1)

typedef enum {
    PHASE_IDLE = 0,
    PHASE_BENCH = 1,
    PHASE_NEUTRAL = 2
} phase_t;

static volatile phase_t g_phase = PHASE_IDLE;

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

static uint32_t g_keygen_us[N_ITERS];
static uint32_t g_sign_us[N_ITERS];
static uint32_t g_verify_us[N_ITERS];
static uint32_t g_total_us[N_ITERS];
static uint8_t g_sign_ok[N_ITERS];
static uint8_t g_verify_ok[N_ITERS];

// ===== Wi-Fi / HTTP =====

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
                       "attachment; filename=\"mldsa87_energy.csv\"");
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
        .uri = "/mldsa87_energy.csv",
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
               "keygen_us,sign_us,verify_us,total_us,"
               "keygen_energy_est_uJ,sign_energy_est_uJ,verify_energy_est_uJ,"
               "total_energy_est_uJ,sign_ok,verify_ok\n");

    for (int i = 0; i < N_ITERS; i++) {
        const double keygen_energy_uj = net_power_mw * g_keygen_us[i] / 1000.0;
        const double sign_energy_uj = net_power_mw * g_sign_us[i] / 1000.0;
        const double verify_energy_uj = net_power_mw * g_verify_us[i] / 1000.0;
        const double total_energy_uj = net_power_mw * g_total_us[i] / 1000.0;

        fprintf(f, "ML-DSA-%d,%d,%d,%" PRIu32 ",%.3f,%.3f,%.3f,%.3f,%.3f,"
                   "%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ","
                   "%.6f,%.6f,%.6f,%.6f,%u,%u\n",
                MLD_CONFIG_PARAMETER_SET, i + 1, i % 1000, g_acc.bench_n,
                bus_voltage_mv, current_ma, idle_power_mw, bench_power_mw,
                net_power_mw, g_keygen_us[i], g_sign_us[i], g_verify_us[i],
                g_total_us[i], keygen_energy_uj, sign_energy_uj,
                verify_energy_uj, total_energy_uj,
                (unsigned)g_sign_ok[i], (unsigned)g_verify_ok[i]);
    }

    fclose(f);
    ESP_LOGI(TAG, "CSV gravado em %s", CSV_PATH);
    return ESP_OK;
}

// ===== Task INA219 (CPU0) =====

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
        .max_current_A  = 0.2048f,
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

    if (period == 0) {
        period = 1;
    }

    TickType_t last = xTaskGetTickCount();

    for (;;) {
        int32_t mv = 0;
        int32_t ma = 0;
        int32_t mw = 0;

        if (ina219_read_bus_voltage_mv(&dev, &mv) == ESP_OK &&
            ina219_read_current_ma(&dev, &ma)     == ESP_OK &&
            ina219_read_power_mw(&dev, &mw)       == ESP_OK) {

            phase_t ph = g_phase;

            if (ph == PHASE_IDLE) {
                g_acc.idle_sum_mw += (uint64_t)mw;
                g_acc.idle_sum_mv += (uint64_t)mv;
                g_acc.idle_sum_ma += (uint64_t)ma;
                g_acc.idle_n      += 1;
            } else if (ph == PHASE_BENCH) {
                g_acc.bench_sum_mw += (uint64_t)mw;
                g_acc.bench_sum_mv += (uint64_t)mv;
                g_acc.bench_sum_ma += (uint64_t)ma;
                g_acc.bench_n      += 1;
            }
        }

        vTaskDelayUntil(&last, period);
    }
}

// ===== Guard RTC (evita re-execução após soft-reset) =====

typedef struct {
    uint32_t magic;
    bool     done;
} rtc_guard_t;

#define GUARD_MAGIC 0xB16B00B5

static RTC_NOINIT_ATTR rtc_guard_t g_guard;

static void guard_init_on_boot(void)
{
    esp_reset_reason_t rr = esp_reset_reason();

    if (rr == ESP_RST_POWERON  ||
        rr == ESP_RST_EXT      ||
        rr == ESP_RST_BROWNOUT ||
        g_guard.magic != GUARD_MAGIC) {

        g_guard.magic = GUARD_MAGIC;
        g_guard.done  = false;
    }
}

// ===== Task de benchmark (CPU1) =====

static void bench_task(void *arg)
{
    bool csv_ready = false;

    if (g_guard.done) {
        for (;;) vTaskDelay(portMAX_DELAY);
    }

#if CONFIG_PM_ENABLE
    esp_pm_lock_handle_t lock_cpu = NULL;
    esp_pm_lock_handle_t lock_ls  = NULL;

    esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX,    0, "bench", &lock_cpu);
    esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP,  0, "bench", &lock_ls);

    if (lock_cpu) esp_pm_lock_acquire(lock_cpu);
    if (lock_ls)  esp_pm_lock_acquire(lock_ls);
#endif

    // ===== Buffers ML-DSA alocados no heap (chaves são grandes) =====
    uint8_t *pk  = malloc(CRYPTO_PUBLICKEYBYTES);
    uint8_t *sk  = malloc(CRYPTO_SECRETKEYBYTES);
    uint8_t *sig = malloc(CRYPTO_BYTES);

    if (!pk || !sk || !sig) {
        printf("ENERGY,NaN,NaN,NaN,NaN,NaN,NaN\n");
        fflush(stdout);
        goto cleanup;
    }

    // ===== Fase de idle — mede consumo de base =====
    g_phase = PHASE_IDLE;
    vTaskDelay(pdMS_TO_TICKS(BENCH_START_DELAY_MS));
    g_phase = PHASE_NEUTRAL;

    // ===== Aquecimento (não contabilizado) =====
    for (int i = 0; i < WARMUP; i++) {
        const int idx  = i % 1000;
        size_t    siglen = 0;

        PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal(pk, sk, COINS_KEYPAIR[idx]);

        PQCP_MLDSA_NATIVE_MLDSA87_signature_internal(
            sig, &siglen,
            COINS_ENC[idx], 32,
            NULL, 0,
            COINS_ENC[idx],
            sk, 0);

        PQCP_MLDSA_NATIVE_MLDSA87_verify_internal(
            sig, siglen,
            COINS_ENC[idx], 32,
            NULL, 0,
            pk, 0);

        if ((i % 25) == 0) vTaskDelay(0);
    }

    // ===== Benchmark medido =====
    g_bench_t0_us = esp_timer_get_time();
    g_phase       = PHASE_BENCH;

    for (int i = 0; i < N_ITERS; i++) {
        const int idx  = i % 1000;
        size_t    siglen = 0;
        uint64_t t0 = esp_timer_get_time();

        PQCP_MLDSA_NATIVE_MLDSA87_keypair_internal(pk, sk, COINS_KEYPAIR[idx]);
        uint64_t t1 = esp_timer_get_time();

        int sign_ret = PQCP_MLDSA_NATIVE_MLDSA87_signature_internal(
            sig, &siglen,
            COINS_ENC[idx], 32,
            NULL, 0,
            COINS_ENC[idx],
            sk, 0);
        uint64_t t2 = esp_timer_get_time();

        int verify_ret = PQCP_MLDSA_NATIVE_MLDSA87_verify_internal(
            sig, siglen,
            COINS_ENC[idx], 32,
            NULL, 0,
            pk, 0);
        uint64_t t3 = esp_timer_get_time();

        g_keygen_us[i] = (uint32_t)(t1 - t0);
        g_sign_us[i] = (uint32_t)(t2 - t1);
        g_verify_us[i] = (uint32_t)(t3 - t2);
        g_total_us[i] = (uint32_t)(t3 - t0);
        g_sign_ok[i] = (sign_ret == 0);
        g_verify_ok[i] = (verify_ret == 0);

        if ((i % 25) == 0) vTaskDelay(0);
    }

    g_bench_t1_us = esp_timer_get_time();
    g_phase       = PHASE_NEUTRAL;

    // Aguarda o INA219 processar as últimas amostras
    vTaskDelay(pdMS_TO_TICKS(20));

    // ===== Cálculo e saída de energia =====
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
        double dt_ms     = (double)(g_bench_t1_us - g_bench_t0_us) / 1000.0;
        double E_total_uJ = dP_mW * dt_ms;
        double E_total_mJ = E_total_uJ / 1000.0;
        double E_per_uJ   = N_ITERS ? E_total_uJ / (double)N_ITERS : 0.0;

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

cleanup:
    free(pk);
    free(sk);
    free(sig);

#if CONFIG_PM_ENABLE
    if (lock_ls)  { esp_pm_lock_release(lock_ls);  esp_pm_lock_delete(lock_ls);  }
    if (lock_cpu) { esp_pm_lock_release(lock_cpu); esp_pm_lock_delete(lock_cpu); }
#endif

    if (csv_ready) {
        wifi_init_sta();
        if (start_file_server() != NULL) {
            gpio_set_level(STATUS_LED_GPIO, 1);
        }
    }

    g_guard.done = true;

    for (;;) vTaskDelay(pdMS_TO_TICKS(1000));
}

// ===== app_main =====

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
        "mldsa_bench",
        BENCH_TASK_STACK / sizeof(StackType_t),
        NULL,
        BENCH_TASK_PRIO,
        NULL,
        BENCH_TASK_CORE
    );

    for (;;) vTaskDelay(portMAX_DELAY);
}