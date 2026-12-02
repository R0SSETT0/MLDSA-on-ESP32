// main/energy_ecdsa.c — ECDSA bench + energia média (sem Wi-Fi/HTTP, só impressão final)
// Coerente com o fluxograma:
//
// CPU 0 -> task_ina (Core 0)
//   - Fase idle: PHASE_IDLE      -> coleta P_idle e escreve no acumulador
//   - Fase bench: PHASE_BENCH    -> coleta P_bench e escreve no acumulador
//   - Fases neutras: PHASE_NEUTRAL -> não acumula nada
//
// CPU 1 -> bench_task (Core 1)
//   - Fase idle: delay para coleta do P_idle
//   - Fase neutra: aquecimento de WARMUP iterações
//   - Fase bench: benchmark de N_ITERS com marcação de tempo
//   - Fase neutra final: lê acumulador, calcula P_idle, P_bench, Δt, E_total_mJ,
//                        E_por_op_µJ e imprime CSV (linha única ENERGY,...)
//
// Alterações em relação à versão ECDH/INA226:
//   1. Algoritmo trocado de ECDH para ECDSA (sign + verify por iteração)
//   2. Módulo de corrente trocado de INA226 para INA219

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

// -----------------------------------------------------------------------
// Troca INA226 -> INA219
// Certifique-se de que o componente/driver INA219 está no seu CMakeLists.txt
// e que o header abaixo corresponde ao nome adotado pelo driver que você usa.
// -----------------------------------------------------------------------
#include "ina.h"   // <-- substituído de "ina.h" (INA226)

// mbedTLS (ECDSA)  <-- substituído de mbedtls/ecdh.h
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"       // ECDSA sign/verify
#include "mbedtls/md.h"
#include "mbedtls/hmac_drbg.h"
#include "mbedtls/sha256.h"      // hash da mensagem antes de assinar

// ===== Parâmetros =====
#define N_ITERS              30
#define WARMUP               0
#define BENCH_START_DELAY_MS 1000  // Fase idle: janela para medir P_idle

// -----------------------------------------------------------------------
// INA219: endereço I2C padrão (A0=GND, A1=GND) = 0x40
// -----------------------------------------------------------------------
#ifndef INA219_I2C_ADDR
#define INA219_I2C_ADDR 0x40      // <-- era INA226_I2C_ADDR
#endif

#define INA_TASK_STACK   (4096)
#define INA_TASK_PRIO    (4)
#define INA_TASK_CORE    (0)

#define BENCH_TASK_STACK (40960)
#define BENCH_TASK_PRIO  (5)
#define BENCH_TASK_CORE  (1)

#define WIFI_SSID "WIFI"
#define WIFI_PASS "WIFI_PASS"
#define CSV_PATH "/spiffs/ecdsa_p521_energy.csv"
#ifndef STATUS_LED_GPIO
#define STATUS_LED_GPIO GPIO_NUM_2
#endif

static const char *TAG = "ENERGY_ECDSA";

// ===== Curva =====
// P-256 — mesma curva da versão ECDH; compatível com ECDSA
#define ECDSA_GID  MBEDTLS_ECP_DP_SECP521R1   // <-- era ECDH_GID

// Tamanho do hash SHA-256 usado como mensagem a assinar
#define HASH_LEN   32

// ===== Fases de energia (fluxograma) =====
typedef enum {
    PHASE_IDLE    = 0,
    PHASE_BENCH   = 1,
    PHASE_NEUTRAL = 2
} phase_t;

static volatile phase_t g_phase = PHASE_IDLE;

// ===== Acumulador de potência (mW) =====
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

// Janela temporal do bench
static volatile uint64_t g_bench_t0_us = 0;
static volatile uint64_t g_bench_t1_us = 0;

// Flag: INA disponível?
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
                       "attachment; filename=\"ecdsa_p521_energy.csv\"");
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
        .uri = "/ecdsa_p521_energy.csv",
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
        fprintf(f, "ECDSA-P521,%d,%d,%" PRIu32 ",%.3f,%.3f,%.3f,%.3f,%.3f,"
                   "%" PRIu32 ",%.6f,%u\n",
                i + 1, i, g_acc.bench_n, bus_voltage_mv, current_ma,
                idle_power_mw, bench_power_mw, net_power_mw, g_iter_us[i],
                energy_uj, (unsigned)g_iter_ok[i]);
    }

    fclose(f);
    ESP_LOGI(TAG, "CSV gravado em %s", CSV_PATH);
    return ESP_OK;
}

// ====== INA219 stream task (CPU0) ======
static void ina_task(void *arg)
{
    ina219_t dev;
    ina219_cfg_t cfg = {
        .port           = I2C_NUM_0,
        .sda_io         = GPIO_NUM_21,
        .scl_io         = GPIO_NUM_22,
        .clk_hz         = 100000,
        .i2c_addr       = 0x40,
        .shunt_ohms     = 0.1f,
        .max_current_A  = 0.4f,
        .install_driver = true
    };

    if (ina219_init(&dev, &cfg) != ESP_OK) {
        g_ina_ok = false;
        vTaskDelete(NULL);
        return;
    }
    g_ina_ok = true;

    const int INA_PERIOD_MS = 10;
    TickType_t period = pdMS_TO_TICKS(INA_PERIOD_MS);
    if (period == 0) period = 1;
    TickType_t last = xTaskGetTickCount();

    for (;;) {
        int32_t mv = 0, ma = 0, mw = 0;

        // INA219 possui registrador POWER com LSB calibrado (20 * current_LSB).
        // Lemos diretamente para consistência com a versão INA226.
        if (ina219_read_bus_voltage_mv(&dev, &mv) == ESP_OK &&
            ina219_read_current_ma(&dev, &ma)     == ESP_OK &&
            ina219_read_power_mw(&dev, &mw)       == ESP_OK)
        {
            phase_t ph = g_phase;
            if (ph == PHASE_IDLE) {
                g_acc.idle_sum_mw  += (uint64_t) mw;
                g_acc.idle_sum_mv  += (uint64_t) mv;
                g_acc.idle_sum_ma  += (uint64_t) ma;
                g_acc.idle_n       += 1;
            } else if (ph == PHASE_BENCH) {
                g_acc.bench_sum_mw += (uint64_t) mw;
                g_acc.bench_sum_mv += (uint64_t) mv;
                g_acc.bench_sum_ma += (uint64_t) ma;
                g_acc.bench_n      += 1;
            }
            // PHASE_NEUTRAL → não acumula
        }
        vTaskDelayUntil(&last, period);
    }
}

// ====== Guard RTC para evitar rerun acidental ======
typedef struct { uint32_t magic; bool done; } rtc_guard_t;
#define GUARD_MAGIC 0xECDA0001u   // <-- magic atualizado (era 0xEC0DEC01)
static RTC_NOINIT_ATTR rtc_guard_t g_guard;

static void guard_init_on_boot(void)
{
    esp_reset_reason_t rr = esp_reset_reason();
    if (rr == ESP_RST_POWERON || rr == ESP_RST_EXT ||
        rr == ESP_RST_BROWNOUT || g_guard.magic != GUARD_MAGIC) {
        g_guard.magic = GUARD_MAGIC;
        g_guard.done  = false;
    }
}

// ====== DRBG determinístico (reprodutível) ======
static void hmac_sha256_raw(const void *key, size_t klen,
                             const void *msg, size_t mlen,
                             unsigned char out[32])
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_md_hmac(md,
                    (const unsigned char *) key, klen,
                    (const unsigned char *) msg, mlen,
                    out);
}

static void make_seed(int iter, char side, unsigned char out[32])
{
    // Prefixo atualizado para refletir ECDSA
    static const char KEY[] = "TCC|ECDSA|SEED|energy";
    char msg[64];
    int n = snprintf(msg, sizeof(msg),
                     "gid=%d|side=%c|iter=%d",
                     (int) ECDSA_GID, side, iter);
    hmac_sha256_raw(KEY, sizeof(KEY) - 1, msg, (size_t) n, out);
}

// ====== Corpo de uma iteração ECDSA ======
// ------------------------------------------------------------------
// Cada iteração executa:
//   1. Geração de par de chaves (privada d + pública Q)
//   2. Hash SHA-256 de uma mensagem sintética
//   3. Assinatura ECDSA (sign)  →  (r, s)
//   4. Verificação ECDSA (verify) da assinatura produzida
//
// Isso modela um ciclo completo sign+verify, equivalente em esforço
// ao handshake ECDH da versão anterior.
// ------------------------------------------------------------------
static inline int ecdsa_iter(int iter)
{
    mbedtls_ecp_group       grp;
    mbedtls_mpi             d;          // chave privada
    mbedtls_ecp_point       Q;          // chave pública
    mbedtls_hmac_drbg_context drbg;
    mbedtls_mpi             r, s;       // componentes da assinatura

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&Q);
    mbedtls_hmac_drbg_init(&drbg);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    // Seed determinístico por iteração
    unsigned char seed[32];
    make_seed(iter, 'S', seed);  // 'S' = signer
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    int ret = mbedtls_hmac_drbg_seed_buf(&drbg, md, seed, sizeof(seed));
    if (ret != 0) goto cleanup;
    mbedtls_hmac_drbg_set_reseed_interval(&drbg, 0x7fffffff);

    // Carrega a curva
    ret = mbedtls_ecp_group_load(&grp, ECDSA_GID);
    if (ret != 0) goto cleanup;

    // 1. Geração do par de chaves
    ret = mbedtls_ecp_gen_keypair(&grp, &d, &Q,
                                  mbedtls_hmac_drbg_random, &drbg);
    if (ret != 0) goto cleanup;

    // 2. Mensagem sintética: hash SHA-256 de "iter || side"
    unsigned char hash[HASH_LEN];
    {
        char msg_buf[32];

        int msg_len =
            snprintf(
                msg_buf,
                sizeof(msg_buf),
                "msg|iter=%d",
                iter
            );

        mbedtls_sha256_context sha;

        mbedtls_sha256_init(&sha);

        ret = mbedtls_sha256_starts(&sha, 0);
        if (ret == 0) {
            ret = mbedtls_sha256_update(&sha,
                                        (const unsigned char *)msg_buf,
                                        (size_t)msg_len);
        }
        if (ret == 0) ret = mbedtls_sha256_finish(&sha, hash);
        mbedtls_sha256_free(&sha);
    }
    if (ret != 0) goto cleanup;

    // 3. Assinatura ECDSA
    //    Usamos a interface de baixo nível (sign_det_ext ou sign_restartable)
    //    para compatibilidade ampla com versões do mbedTLS no ESP-IDF.
    ret = mbedtls_ecdsa_sign(&grp, &r, &s, &d,
                             hash, HASH_LEN,
                             mbedtls_hmac_drbg_random, &drbg);
    if (ret != 0) goto cleanup;

    // 4. Verificação ECDSA
    ret = mbedtls_ecdsa_verify(&grp, hash, HASH_LEN, &Q, &r, &s);

    // Cleanup
cleanup:
    mbedtls_hmac_drbg_free(&drbg);
    mbedtls_ecp_group_free(&grp);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    return ret;
}

// ====== Benchmark ECDSA (CPU1) ======
static void bench_task(void *arg)
{
    bool csv_ready = false;

    if (g_guard.done) {
        for (;;) vTaskDelay(portMAX_DELAY);
    }

#if CONFIG_PM_ENABLE
    esp_pm_lock_handle_t lock_cpu = NULL, lock_ls = NULL;
    esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "bench", &lock_cpu);
    esp_pm_lock_create(ESP_PM_NO_LIGHT_SLEEP, 0, "bench", &lock_ls);
    if (lock_cpu) esp_pm_lock_acquire(lock_cpu);
    if (lock_ls)  esp_pm_lock_acquire(lock_ls);
#endif

    // ---------- Fase idle ----------
    g_phase = PHASE_IDLE;
    vTaskDelay(pdMS_TO_TICKS(BENCH_START_DELAY_MS));

    // ---------- Fase neutra (warmup) ----------
    g_phase = PHASE_NEUTRAL;

    for (int i = 0; i < WARMUP; i++) {
        (void)ecdsa_iter(i);    // <-- era ecdh_iter
        if ((i % 25) == 0) vTaskDelay(0);
    }

    // ---------- Fase bench ----------
    g_bench_t0_us = esp_timer_get_time();
    g_phase       = PHASE_BENCH;

    for (int i = 0; i < N_ITERS; i++) {
        uint64_t iter_start_us = esp_timer_get_time();
        int iter_ret = ecdsa_iter(i);
        g_iter_us[i] = (uint32_t)(esp_timer_get_time() - iter_start_us);
        g_iter_ok[i] = (iter_ret == 0);
        if ((i % 25) == 0) vTaskDelay(0);
    }

    g_bench_t1_us = esp_timer_get_time();
    g_phase       = PHASE_NEUTRAL;

    // Dá tempo de a INA task registrar últimas amostras
    vTaskDelay(pdMS_TO_TICKS(20));

    // ---------- Fase neutra final: calcula e imprime ----------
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
        double dt_ms      = (double)(g_bench_t1_us - g_bench_t0_us) / 1000.0;

        double E_total_uJ = dP_mW * dt_ms;
        double E_total_mJ = E_total_uJ / 1000.0;
        double E_per_uJ   = (N_ITERS ? E_total_uJ / (double) N_ITERS : 0.0);

        // ENERGY,P_idle_mW,P_bench_mW,delta_mW,dt_ms,E_total_mJ,E_per_iter_uJ
        printf("ENERGY,%.3f,%.3f,%.3f,%.3f,%.6f,%.6f\n",
               P_idle_mW, P_bench_mW, dP_mW, dt_ms, E_total_mJ, E_per_uJ);
        fflush(stdout);
    }

    if (write_energy_csv(P_idle_mW, V_bench_mV, I_bench_mA,
                         P_bench_mW, dP_mW) == ESP_OK) {
        csv_ready = true;
    }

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

// ====== app_main ======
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

    xTaskCreatePinnedToCore(ina_task,
                            "ina_stream",
                            INA_TASK_STACK,
                            NULL,
                            INA_TASK_PRIO,
                            NULL,
                            INA_TASK_CORE);

    xTaskCreatePinnedToCore(bench_task,
                            "ecdsa_bench",          // <-- era "ecdh_bench"
                            BENCH_TASK_STACK,
                            NULL,
                            BENCH_TASK_PRIO,
                            NULL,
                            BENCH_TASK_CORE);

    for (;;) vTaskDelay(portMAX_DELAY);
}