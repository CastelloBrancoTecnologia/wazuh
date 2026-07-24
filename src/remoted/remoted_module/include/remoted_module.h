/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) 2015, Wazuh Inc.
 * July 17, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_MODULE_H
#define _REMOTED_MODULE_H

/*
 * C-ABI bridge for the remoted C++ module.
 *
 * This is the ONLY header shared between remoted's C code and the C++ module.
 * It exposes a POD configuration struct plus start/stop entry points, so the
 * C daemon can launch and configure the C++ worker without ever seeing any C++
 * type. remoted links the module directly (see src/remoted/CMakeLists.txt),
 * mirroring how it already consumes librouter.so.
 */

// Define EXPORTED for any platform
#if __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

#include <stdbool.h>

#ifdef __cplusplus
extern "C"
{
#endif

#include "commonDefs.h" // full_log_fnc_t

    /**
     * @brief <remote><https><verification_mode> values.
     *
     * Kept in sync by hand with the config-parser mirror in
     * src/config/include/remote-config.h (REMOTED_HTTPS_VERIFY_*), since the value
     * crosses the C-ABI boundary as a plain int.
     */
    enum
    {
        REMOTED_MODULE_HTTPS_VERIFY_NONE = 0,
        REMOTED_MODULE_HTTPS_VERIFY_CERTIFICATE = 1,
        REMOTED_MODULE_HTTPS_VERIFY_FULL = 2
    };

    /**
     * @brief Configuration passed from remoted (C) to the C++ module.
     *
     * POD struct with fixed-size buffers so the ABI is stable and it compiles
     * cleanly both as C99 (remoted) and C++17 (the module). The struct is owned
     * by the caller; the module copies whatever it needs during start().
     */
    typedef struct remoted_module_config_t
    {
        int worker_threads;         ///< Number of worker threads the module should run.
        int queue_size;             ///< Input queue capacity.
        int port;                   ///< HTTPS listening port (<=0 -> module default/env).
        bool worker_node;           ///< true if this manager is a cluster worker node.
        char cluster_name[256];     ///< Cluster name.
        char node_name[256];        ///< Cluster node name.
        char certificate_path[512]; ///< TLS certificate chain (PEM) path (empty -> default/env).
        char private_key_path[512]; ///< TLS private key (PEM) path (empty -> default/env).
        int io_threads;             ///< HTTPS I/O threads (<=0 -> module default/env).
        int http_worker_threads;    ///< HTTPS handler worker-pool size (<=0 -> worker_threads/default/env).
        char bind_address[256];     ///< HTTPS listen address (empty -> module default/env).
        char ca_path[512];          ///< CA bundle (PEM) for client-certificate verification (empty -> disabled).
        char ciphers[256];          ///< OpenSSL cipher list override (empty -> library default).
        int verification_mode;      ///< REMOTED_MODULE_HTTPS_VERIFY_* (client-certificate verification).
        long max_body_size;         ///< Request body cap in bytes (<=0 -> module default/env).
    } remoted_module_config_t;

    /**
     * @brief Start the C++ module. Launches its worker thread and returns
     *        immediately; the module owns the thread's lifecycle.
     *
     * All exceptions are caught at the boundary, so this never throws into C.
     *
     * @param callbackLog   Logging callback (remoted passes mtLoggingFunctionsWrapper).
     * @param configuration Module configuration (may be NULL -> defaults are used).
     */
    EXPORTED void remoted_module_start(full_log_fnc_t callbackLog, const remoted_module_config_t* configuration);

    /**
     * @brief Stop the C++ module. Signals the worker thread and joins it.
     *        Safe to call even if the module was never started.
     */
    EXPORTED void remoted_module_stop(void);

#ifdef __cplusplus
}
#endif

// Function-pointer typedefs, useful if the module is ever loaded via dlopen/dlsym.
typedef void (*remoted_module_start_func)(full_log_fnc_t callbackLog, const remoted_module_config_t* configuration);
typedef void (*remoted_module_stop_func)(void);

#endif // _REMOTED_MODULE_H
