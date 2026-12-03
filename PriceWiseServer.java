
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class PriceWiseServer {

    static final Map<String, String> sessions =
        new ConcurrentHashMap<>();

    static final Path USERS_FILE = Path.of("users.txt");

    public static void main(String[] args) throws IOException {

        int port = Integer.parseInt(
            System.getenv().getOrDefault("PORT", "8081")
        );

        HttpServer server = HttpServer.create(
            new InetSocketAddress("0.0.0.0", port), 0
        );

        server.createContext("/api/register",
            PriceWiseServer::register);

        server.createContext("/api/login",
            PriceWiseServer::login);

        server.createContext("/api/logout",
            PriceWiseServer::logout);

        server.createContext("/api/me",
            PriceWiseServer::me);

        server.createContext("/",
            PriceWiseServer::serveFile);

        server.start();

        System.out.println("PriceWisePro Server Started!");
        System.out.println("Port: " + port);
    }

    // USER REGISTRATION

    static void register(HttpExchange ex) throws IOException {

        if (!ex.getRequestMethod().equals("POST")) {
            send(ex, 405,
                "{\"message\":\"Method not allowed\"}");
            return;
        }

        Map<String, String> data = readJson(ex);

        String name = data.getOrDefault("name", "").trim();
        String email = data.getOrDefault("email", "")
                           .trim().toLowerCase();
        String password = data.getOrDefault("password", "");

        if (name.isBlank() || name.length() > 80 ||
            !email.matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$") ||
            password.length() < 8) {

            send(ex, 400,
                "{\"message\":\"Enter valid details. Password must have at least 8 characters.\"}");
            return;
        }

        Properties users = loadUsers();

        if (users.containsKey(email)) {
            send(ex, 409,
                "{\"message\":\"Email already registered\"}");
            return;
        }

        try {
            users.setProperty(email, hashPassword(password));
            saveUsers(users);

            send(ex, 201,
                "{\"message\":\"Registration successful. Please login.\"}");

        } catch (Exception e) {
            send(ex, 500,
                "{\"message\":\"Registration failed\"}");
        }
    }

    // USER LOGIN

    static void login(HttpExchange ex) throws IOException {

        if (!ex.getRequestMethod().equals("POST")) {
            send(ex, 405,
                "{\"message\":\"Method not allowed\"}");
            return;
        }

        Map<String, String> data = readJson(ex);

        String email = data.getOrDefault("email", "")
                           .trim().toLowerCase();

        String password = data.getOrDefault("password", "");

        Properties users = loadUsers();

        String savedHash = users.getProperty(email);

        if (savedHash == null ||
            !verifyPassword(password, savedHash)) {

            send(ex, 401,
                "{\"message\":\"Invalid email or password\"}");
            return;
        }

        String token = UUID.randomUUID().toString();

        sessions.put(token, email);

        String cookie =
            "PWSESSION=" + token +
            "; HttpOnly; SameSite=Lax; Path=/";

        if ("https".equalsIgnoreCase(
            ex.getRequestHeaders().getFirst("X-Forwarded-Proto"))) {
            cookie += "; Secure";
        }

        ex.getResponseHeaders().add("Set-Cookie", cookie);

        send(ex, 200,
            "{\"message\":\"Login successful\"}");
    }

    // USER LOGOUT

    static void logout(HttpExchange ex) throws IOException {

        String token = getSessionToken(ex);

        if (token != null) {
            sessions.remove(token);
        }

        ex.getResponseHeaders().add(
            "Set-Cookie",
            "PWSESSION=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
        );

        send(ex, 200,
            "{\"message\":\"Logged out successfully\"}");
    }

    // CHECK LOGIN STATUS

    static void me(HttpExchange ex) throws IOException {

        String token = getSessionToken(ex);

        String email = token == null
            ? null : sessions.get(token);

        if (email == null) {

            send(ex, 401,
                "{\"message\":\"Not logged in\"}");

        } else {

            send(ex, 200,
                "{\"loggedIn\":true,\"email\":\"" +
                escapeJson(email) + "\"}");
        }
    }

    // GET SESSION TOKEN

    static String getSessionToken(HttpExchange ex) {

        List<String> cookies =
            ex.getRequestHeaders().get("Cookie");

        if (cookies == null) return null;

        for (String cookie : cookies) {

            for (String part : cookie.split(";")) {

                String item = part.trim();

                if (item.startsWith("PWSESSION=")) {
                    return item.substring(10);
                }
            }
        }

        return null;
    }

    // PASSWORD HASHING

    static String hashPassword(String password)
            throws Exception {

        byte[] salt = new byte[16];

        new SecureRandom().nextBytes(salt);

        PBEKeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            salt,
            210000,
            256
        );

        byte[] hash = SecretKeyFactory
            .getInstance("PBKDF2WithHmacSHA256")
            .generateSecret(spec)
            .getEncoded();

        spec.clearPassword();

        return Base64.getEncoder().encodeToString(salt)
            + ":" +
            Base64.getEncoder().encodeToString(hash);
    }

    static boolean verifyPassword(
            String password, String saved) {

        try {

            String[] parts = saved.split(":");

            byte[] salt =
                Base64.getDecoder().decode(parts[0]);

            byte[] expected =
                Base64.getDecoder().decode(parts[1]);

            PBEKeySpec spec = new PBEKeySpec(
                password.toCharArray(),
                salt,
                210000,
                256
            );

            byte[] actual = SecretKeyFactory
                .getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(spec)
                .getEncoded();

            spec.clearPassword();

            return MessageDigest.isEqual(
                expected, actual
            );

        } catch (Exception e) {
            return false;
        }
    }

    // LOAD USERS

    static Properties loadUsers() throws IOException {

        Properties users = new Properties();

        if (Files.exists(USERS_FILE)) {

            try (InputStream in =
                Files.newInputStream(USERS_FILE)) {

                users.load(in);
            }
        }

        return users;
    }

    // SAVE USERS

    static void saveUsers(Properties users)
            throws IOException {

        try (OutputStream out =
            Files.newOutputStream(USERS_FILE)) {

            users.store(out,
                "PriceWisePro User Accounts");
        }
    }

    // READ JSON

    static Map<String, String> readJson(
            HttpExchange ex) throws IOException {

        String body = new String(
            ex.getRequestBody().readAllBytes(),
            StandardCharsets.UTF_8
        );

        Map<String, String> result = new HashMap<>();

        java.util.regex.Matcher matcher =
            java.util.regex.Pattern.compile(
                "\"(name|email|password)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\""
            ).matcher(body);

        while (matcher.find()) {

            result.put(
                matcher.group(1),
                unescapeJson(matcher.group(2))
            );
        }

        return result;
    }

    static String unescapeJson(String value) {

        return value.replace("\\\"", "\"")
                    .replace("\\\\", "\\")
                    .replace("\\n", "\n")
                    .replace("\\r", "\r");
    }

    static String escapeJson(String value) {

        return value.replace("\\", "\\\\")
                    .replace("\"", "\\\"");
    }

    // SEND RESPONSE

    static void send(
            HttpExchange ex,
            int status,
            String response) throws IOException {

        byte[] data = response.getBytes(
            StandardCharsets.UTF_8
        );

        ex.getResponseHeaders().set(
            "Content-Type",
            "application/json; charset=UTF-8"
        );

        ex.getResponseHeaders().set(
            "Cache-Control", "no-store"
        );

        ex.sendResponseHeaders(status, data.length);

        try (OutputStream out = ex.getResponseBody()) {
            out.write(data);
        }
    }

    // SERVE WEBSITE FILES AND PROTECT HOMEPAGE

    static void serveFile(HttpExchange ex)
            throws IOException {

        String requestPath =
            ex.getRequestURI().getPath();

        // Protect homepage
        if (requestPath.equals("/") ||
            requestPath.equals("/index.html")) {

            String token = getSessionToken(ex);

            if (token == null ||
                !sessions.containsKey(token)) {

                ex.getResponseHeaders().set(
                    "Location", "/login.html"
                );

                ex.sendResponseHeaders(302, -1);
                ex.close();
                return;
            }
        }

        if (requestPath.equals("/")) {
            requestPath = "/index.html";
        }

        Path root = Path.of(".")
                        .toAbsolutePath()
                        .normalize();

        Path file = root.resolve(
            requestPath.substring(1)
        ).normalize();

        if (!file.startsWith(root) ||
            !Files.isRegularFile(file)) {

            byte[] data = "404 - File Not Found"
                .getBytes(StandardCharsets.UTF_8);

            ex.sendResponseHeaders(404, data.length);

            try (OutputStream out =
                ex.getResponseBody()) {

                out.write(data);
            }

            return;
        }

        String contentType = "application/octet-stream";

        if (requestPath.endsWith(".html")) {
            contentType = "text/html; charset=UTF-8";
        }
        else if (requestPath.endsWith(".css")) {
            contentType = "text/css; charset=UTF-8";
        }
        else if (requestPath.endsWith(".js")) {
            contentType = "application/javascript; charset=UTF-8";
        }
        else if (requestPath.endsWith(".png")) {
            contentType = "image/png";
        }
        else if (requestPath.endsWith(".jpg") ||
                 requestPath.endsWith(".jpeg")) {
            contentType = "image/jpeg";
        }
        else if (requestPath.endsWith(".svg")) {
            contentType = "image/svg+xml";
        }
        else if (requestPath.endsWith(".webp")) {
            contentType = "image/webp";
        }

        byte[] data = Files.readAllBytes(file);

        ex.getResponseHeaders().set(
            "Content-Type", contentType
        );

        ex.getResponseHeaders().set(
            "X-Content-Type-Options", "nosniff"
        );

        ex.sendResponseHeaders(200, data.length);

        try (OutputStream out =
            ex.getResponseBody()) {

            out.write(data);
        }
    }
}
