// Copyright 2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in co  mpliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
//////////////////////////////////////////////////////////////////////////////////

package com.example;

import com.code_intelligence.jazzer.api.FuzzedDataProvider;
import com.code_intelligence.jazzer.junit.FuzzTest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.eclipse.jetty.ee9.nested.FileBufferedResponseHandler;
import org.eclipse.jetty.io.ByteBufferPool;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.server.CustomRequestLog;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.server.LocalConnector;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.handler.*;
import org.eclipse.jetty.util.Callback;
import org.junit.jupiter.api.BeforeAll;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collection;


class ServerHandlersFuzzer {
    static Server _server;
    static LocalConnector _connector;
    static Handler.Sequence handlers;
    static String[] methods_arr = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"};
    static Handler[] handler_arr = {new EagerContentHandler(), bufferedResponseHandler(), new ContextHandler(), new DefaultHandler(), new ErrorPageHandler(), fileBufferedResponseHandler(),
            new HotSwapHandler(), new IdleTimeoutHandler(), new InetAccessHandler(), new MovedContextHandler(), new ResourceHandler(), new SecuredRedirectHandler(),
            new ThreadLimitHandler()};

    // ErrorHandler is no longer a Handler, so it cannot be added to the sequence directly.
    static class ErrorPageHandler extends Handler.Abstract {
        private final ErrorHandler errorHandler = new ErrorHandler();

        @Override
        public boolean handle(Request request, Response response, Callback callback) throws Exception {
            return errorHandler.handle(request, response, callback);
        }
    }

    // The buffering handlers only buffer what their own child writes, so give them one that writes the path.
    static Handler bufferedResponseHandler() {
        return new BufferedResponseHandler(new Handler.Abstract() {
            @Override
            public boolean handle(Request request, Response response, Callback callback) throws Exception {
                try (OutputStream out = Content.Sink.asOutputStream(response)) {
                    out.write(request.getHttpURI().getPath().getBytes(StandardCharsets.UTF_8));
                }
                callback.succeeded();
                return true;
            }
        });
    }

    // FileBufferedResponseHandler only exists for EE9 now.
    static Handler fileBufferedResponseHandler() {
        FileBufferedResponseHandler handler = new FileBufferedResponseHandler();
        handler.setHandler(new org.eclipse.jetty.ee9.nested.AbstractHandler() {
            @Override
            public void handle(String target, org.eclipse.jetty.ee9.nested.Request baseRequest, HttpServletRequest request, HttpServletResponse response) throws IOException {
                baseRequest.setHandled(true);
                response.getOutputStream().write(target.getBytes(StandardCharsets.UTF_8));
                response.flushBuffer();
            }
        });
        return new org.eclipse.jetty.ee9.nested.ContextHandler("/", handler).get();
    }

    @BeforeAll
    static void setup() {
        _server = new Server(null, null, ByteBufferPool.NON_POOLING);
        _connector = new LocalConnector(_server, new HttpConnectionFactory(), null);
        _connector.setIdleTimeout(3000);
        _server.addConnector(_connector);
        _server.setRequestLog(new CustomRequestLog(entry -> {}, CustomRequestLog.EXTENDED_NCSA_FORMAT));
    }

    @FuzzTest
    void getResponse(FuzzedDataProvider data) {
        Collection<Handler> handlersCollection = data.pickValues(handler_arr, data.consumeInt(0, handler_arr.length));
        String method = data.pickValue(methods_arr);
        String str = data.consumeString(1000);
        String str1 = data.consumeString(1000);
        String str2 = data.consumeRemainingAsString();

        handlers = new Handler.Sequence();

        for (Handler handler: handlersCollection) {
            handlers.addHandler(handler);
        }

        _server.setHandler(handlers);

        try {
            _server.start();
        } catch (Exception e) {
            throw new RuntimeException("Server start error!");
        }

        try {
            _connector.getResponse(method + " /" + str + " HTTP/1.0\r\n" + str1 + "\r\n\r\n" + str2);
        } catch (Exception e) {
        }

        try {
            _server.stop();
        } catch (Exception e) {
            throw new RuntimeException("Server stop error!");
        }
    }

}