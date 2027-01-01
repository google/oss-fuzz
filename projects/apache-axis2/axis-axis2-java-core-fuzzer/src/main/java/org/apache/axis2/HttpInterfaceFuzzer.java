// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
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
////////////////////////////////////////////////////////////////////////////////

package org.apache.axis2;

import com.code_intelligence.jazzer.api.BugDetectors;
import com.code_intelligence.jazzer.api.FuzzedDataProvider;

import java.io.DataOutputStream;
import java.net.*;
import org.apache.http.client.utils.URIBuilder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.apache.axis2.kernel.SimpleAxis2Server;

public class HttpInterfaceFuzzer extends SimpleAxis2Server {

    private FuzzedDataProvider fuzzedDataProvider;

    public HttpInterfaceFuzzer(FuzzedDataProvider fuzzedDataProvider) throws Exception {
        super(null, null);
        this.fuzzedDataProvider = fuzzedDataProvider;

        deployService("samples.quickstart.service.pojo.StockQuoteService");
    }

    void test() {
        try {
            start();

            var client = HttpClient.newHttpClient();
            String host = "localhost";
            int port = getPort();
            // The request always goes to the server started above, any other destination is a finding.
            BugDetectors.allowNetworkConnections((h, p) -> h.equals(host) && p == port);
            URI uri = new URI("http://" + host + ":" + port + "/axis2/services/StockQuoteService/" + fuzzedDataProvider.consumeRemainingAsString());
            var request = HttpRequest.newBuilder(uri)
                        .GET()
                        .build();
            var reponse = client.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (Exception e) {
            e.printStackTrace();
        } finally {
            try {
                stop();
            } catch (Exception ex) {
                ex.printStackTrace();
            }
        }
    }

    public static void fuzzerInitialize() {
        // Without this, every stop() waits 3 seconds for the client's idle connection.
        System.setProperty("org.apache.axis2.transport.http.server.fastShutdown", "true");
    }

    public static void fuzzerTestOneInput(FuzzedDataProvider fuzzedDataProvider) throws Exception {
        HttpInterfaceFuzzer fixture = new HttpInterfaceFuzzer(fuzzedDataProvider);
        fixture.test();

        fixture = null;
        Thread.sleep(100); // Ensure closed state ready for next instance
    }

    // The port that Axis2's default configuration sets for the HTTP transport.
    private int getPort() {
        return Integer.parseInt((String) configContext.getAxisConfiguration()
                .getTransportIn("http").getParameter("port").getValue());
    }
}