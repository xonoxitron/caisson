/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Matteo Pisani (@xonoxitron)
 *
 * Minimal audited Envoy Proxy-Wasm v0.2.1 static C ABI shim for CAISSON `.bee` shields.
 * Imports ONLY the allowlisted `env.proxy_*` host callbacks (ZERO WASI syscall imports).
 */

#include <stddef.h>
#include <stdint.h>

#define PROXY_RESULT_OK 0u
#define PROXY_ACTION_CONTINUE 0u
#define PROXY_ACTION_PAUSE 1u
#define PROXY_BUFFER_HTTP_REQUEST_BODY 0u
#define PROXY_BUFFER_DOWNSTREAM_DATA 2u

#define CAISSON_MAX_FRAME_BYTES 16384u

/* Allowlisted Envoy Proxy-Wasm host imports (verified by caisson-verify wasmparser gate) */
extern uint32_t proxy_get_buffer_bytes(
    uint32_t type,
    uint32_t start,
    uint32_t length,
    uint32_t* return_buffer_data,
    uint32_t* return_buffer_size);

extern uint32_t proxy_send_local_response(
    uint32_t status_code,
    const char* status_code_details_data,
    uint32_t status_code_details_size,
    const char* body_data,
    uint32_t body_size,
    const char* additional_headers_data,
    uint32_t additional_headers_size,
    uint32_t grpc_status);

/* Pure LangSec guard entrypoint emitted by caisson-guard / caisson-dsl.
 * Returns 0 on ALLOW, or HTTP status code (400/403) on DENY. */
extern uint32_t caisson_inspect_frame(const uint8_t* ptr, uint32_t len);

/* Proxy-Wasm v0.2.1 ABI version marker export */
void proxy_abi_version_0_2_1(void) {}

uint32_t proxy_on_downstream_data(uint32_t context_id, uint32_t data_size, uint32_t end_of_stream) {
    (void)context_id;
    (void)end_of_stream;

    if (data_size > CAISSON_MAX_FRAME_BYTES) {
        static const char msg[] = "caisson: frame exceeds hard ceiling";
        proxy_send_local_response(400u, msg, (uint32_t)(sizeof(msg) - 1u), msg, (uint32_t)(sizeof(msg) - 1u), 0, 0, 0);
        return PROXY_ACTION_PAUSE;
    }

    uint32_t buf_ptr = 0;
    uint32_t buf_len = 0;
    if (proxy_get_buffer_bytes(PROXY_BUFFER_DOWNSTREAM_DATA, 0u, data_size, &buf_ptr, &buf_len) != PROXY_RESULT_OK) {
        static const char err[] = "caisson: fail-closed buffer read error";
        proxy_send_local_response(400u, err, (uint32_t)(sizeof(err) - 1u), err, (uint32_t)(sizeof(err) - 1u), 0, 0, 0);
        return PROXY_ACTION_PAUSE;
    }

    const uint32_t verdict = caisson_inspect_frame((const uint8_t*)(uintptr_t)buf_ptr, buf_len);
    if (verdict != 0u) {
        static const char denied[] = "caisson: blocked by verified .bee shield";
        proxy_send_local_response(verdict, denied, (uint32_t)(sizeof(denied) - 1u), denied, (uint32_t)(sizeof(denied) - 1u), 0, 0, 0);
        return PROXY_ACTION_PAUSE;
    }
    return PROXY_ACTION_CONTINUE;
}
