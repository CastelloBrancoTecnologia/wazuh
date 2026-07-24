/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) 2015, Wazuh Inc.
 * July 25, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "deferredForwarder.hpp"

#include <asio/post.hpp>
#include <asio/thread_pool.hpp>

#include <string_view>
#include <utility>

namespace remoted::downstream
{
    namespace
    {
        remoted::http::HttpResponse serviceUnavailable()
        {
            remoted::http::HttpResponse response {503, R"({"error":"Service unavailable","code":503})", {}};
            response.headers.emplace_back("Content-Type", "application/json");
            return response;
        }
    } // namespace

    remoted::http::HttpResponse eventsPostProcessor(DownstreamError error, const DownstreamResponse& response)
    {
        if (error != DownstreamError::None)
        {
            return serviceUnavailable(); // could not reach / no timely answer -> the agent retries
        }

        const int status = response.status;
        if (status >= 200 && status < 300)
        {
            // The engine accepted/enqueued the batch (it does not fully process it here).
            return remoted::http::HttpResponse {202, "", {}};
        }
        if (status == 400)
        {
            return remoted::http::HttpResponse::json(400, R"({"error":"Invalid event batch","code":400})");
        }
        if (status == 413)
        {
            return remoted::http::HttpResponse::json(413, R"({"error":"Request payload is too large","code":413})");
        }
        return serviceUnavailable(); // 5xx / unexpected -> treat as a transient server-side failure
    }

    struct DeferredForwarder::Impl
    {
        Impl(std::shared_ptr<IDownstreamClient> downstreamClient,
             std::shared_ptr<DeferredWorkLimiter> workLimiter,
             std::size_t postProcessThreads)
            : client {std::move(downstreamClient)}
            , limiter {std::move(workLimiter)}
            , postPool {postProcessThreads == 0 ? std::size_t {1} : postProcessThreads}
        {
        }

        std::shared_ptr<IDownstreamClient> client;
        std::shared_ptr<DeferredWorkLimiter> limiter;
        asio::thread_pool postPool;
    };

    DeferredForwarder::DeferredForwarder(std::shared_ptr<IDownstreamClient> client,
                                         std::shared_ptr<DeferredWorkLimiter> limiter,
                                         std::size_t postProcessThreads)
        : m_impl {std::make_unique<Impl>(std::move(client), std::move(limiter), postProcessThreads)}
    {
    }

    DeferredForwarder::~DeferredForwarder()
    {
        m_impl->postPool.join(); // drain in-flight post-processing (the client must already be stopped)
    }

    void DeferredForwarder::forward(std::shared_ptr<const remoted::auth::AuthenticatedRequest> req,
                                    std::shared_ptr<remoted::http::IHttpResponder> responder,
                                    DownstreamTarget target,
                                    PostProcessor postProcess)
    {
        auto slot = m_impl->limiter->tryAcquire();
        if (!slot)
        {
            // Too many requests already awaiting downstream: shed with a plain 503 (the agent retries).
            responder->send(serviceUnavailable());
            return;
        }

        // Capture the body view BEFORE moving `req` into the client's keep-alive.
        const std::string_view body = req->payload.bytes();

        // The slot is move-only; wrap it so the (copyable) std::function callback can carry it. It is
        // released when the post-processing task that finally answers is destroyed.
        auto slotPtr = std::make_shared<DeferredWorkLimiter::Slot>(std::move(*slot));

        DownstreamRequest downstreamRequest;
        downstreamRequest.socketPath = std::move(target.socketPath);
        downstreamRequest.method = target.method;
        downstreamRequest.path = std::move(target.path);
        downstreamRequest.contentType = std::move(target.contentType);
        downstreamRequest.body = body;

        auto* postPool = &m_impl->postPool;
        m_impl->client->sendAsync(
            std::move(downstreamRequest),
            /*bodyKeepAlive=*/std::move(req),
            [responder, slotPtr, postProcess, postPool](DownstreamError error, DownstreamResponse response)
            {
                // Offload the (possibly heavy) post-processing off the client's I/O thread.
                asio::post(*postPool,
                           [responder, slotPtr, postProcess, error, response = std::move(response)]
                           { responder->send(postProcess(error, response)); });
            });
    }

} // namespace remoted::downstream
