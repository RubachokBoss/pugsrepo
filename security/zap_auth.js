// HTTP Sender script, Graal.js. Only the isolated fixed app target receives Bearer.
// Credentials and tokens never go to print(), reports, query or global metadata.
var Files = Java.type("java.nio.file.Files");
var Paths = Java.type("java.nio.file.Paths");
var Thread = Java.type("java.lang.Thread");
var HttpRequestHeader = Java.type("org.parosproxy.paros.network.HttpRequestHeader");
var URI = Java.type("org.apache.commons.httpclient.URI");
var config = JSON.parse(String(Files.readString(Paths.get("/home/zap/pugs-private.json"))));
var token = null;
var lastMutation = 0;
var coverage = {};

function ownTarget(msg) {
    var uri = msg.getRequestHeader().getURI();
    return String(uri.getScheme()) === "http" && String(uri.getHost()) === "app" && uri.getPort() === 8080;
}

function sendingRequest(msg, initiator, helper) {
    if (!ownTarget(msg)) {
        msg.getRequestHeader().setHeader("Authorization", null);
        return;
    }
    var path = String(msg.getRequestHeader().getURI().getPath());
    if (path.indexOf("/api/v1/sessions") === 0 || path === "/healthz") {
        msg.getRequestHeader().setHeader("Authorization", null);
        return;
    }
    if (config.actor === "public") return;
    if (token === null) {
        var account = config.credentials[config.actor];
        var login = msg.cloneAll();
        login.setRequestHeader(new HttpRequestHeader("POST", new URI("http://app:8080/api/v1/sessions", true), "HTTP/1.1"));
        login.setRequestBody(JSON.stringify({login: account.login, password: account.password}));
        login.getRequestHeader().setHeader("Content-Type", "application/json");
        login.getRequestHeader().setContentLength(login.getRequestBody().length());
        helper.getHttpSender().sendAndReceive(login, false);
        if (login.getResponseHeader().getStatusCode() !== 201) throw "Synthetic login failed";
        token = JSON.parse(String(login.getResponseBody())).token;
    }
    msg.getRequestHeader().setHeader("Authorization", "Bearer " + token);
    var method = String(msg.getRequestHeader().getMethod());
    if (method === "POST" || method === "DELETE") {
        var now = Date.now();
        var wait = 2200 - (now - lastMutation);
        if (wait > 0) Thread.sleep(wait);
        lastMutation = Date.now();
    }
}

function responseReceived(msg, initiator, helper) {
    if (!ownTarget(msg)) return;
    var path = String(msg.getRequestHeader().getURI().getPath());
    if (path.indexOf("/api/v1/sessions") === 0) return;
    var status = msg.getResponseHeader().getStatusCode();
    if (status === 401 && config.actor !== "public") token = null; // next request reauth; never retry a mutation
    path = path.replace(/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}/g, "{id}");
    var key = String(msg.getRequestHeader().getMethod()) + " " + path + " " + status;
    coverage[key] = (coverage[key] || 0) + 1;
    Files.writeString(Paths.get("/home/zap/zap-coverage.json"), JSON.stringify({actor: config.actor, requests: coverage}));
}
