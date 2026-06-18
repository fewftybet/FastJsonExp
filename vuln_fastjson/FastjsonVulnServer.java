import com.alibaba.fastjson.JSON;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;

public class FastjsonVulnServer {

    public static void main(String[] args) throws Exception {
        int port = 8090;
        if (args.length > 0) {
            port = Integer.parseInt(args[0]);
        }

        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/api/json", new JsonHandler());
        server.createContext("/", new IndexHandler());
        server.setExecutor(null);
        server.start();

        System.out.println("[+] Fastjson 1.2.24 vuln server started on http://0.0.0.0:" + port + "/api/json");
    }

    static class IndexHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            byte[] response = "Fastjson 1.2.24 vuln demo is running.".getBytes("UTF-8");
            exchange.sendResponseHeaders(200, response.length);
            OutputStream os = exchange.getResponseBody();
            os.write(response);
            os.close();
        }
    }

    static class JsonHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            InputStream is = exchange.getRequestBody();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int len;
            while ((len = is.read(buffer)) > 0) {
                baos.write(buffer, 0, len);
            }
            String body = baos.toString("UTF-8");

            String response;
            int statusCode;
            try {
                Object obj = JSON.parseObject(body);
                response = JSON.toJSONString(obj);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                statusCode = 200;
            } catch (Exception e) {
                response = "{\"error\":\"" + e.getMessage().replace("\"", "'") + "\"}";
                statusCode = 500;
            }

            byte[] bytes = response.getBytes("UTF-8");
            exchange.sendResponseHeaders(statusCode, bytes.length);
            OutputStream os = exchange.getResponseBody();
            os.write(bytes);
            os.close();
        }
    }
}
