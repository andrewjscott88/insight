// In-memory Java surface derived from the pinned ZAP v2.17.0 sources, not a ZAP runtime emulator.
// AlertAPI reads TableAlert.read(int) then constructs Alert(RecordAlert); Alert resolves historyId.
// https://github.com/zaproxy/zaproxy/blob/v2.17.0/zap/src/main/java/org/zaproxy/zap/extension/alert/AlertAPI.java
// https://github.com/zaproxy/zaproxy/blob/v2.17.0/zap/src/main/java/org/parosproxy/paros/core/scanner/Alert.java
// ExtensionAlert.getAlert(int) is absent in that version. No mock opens a socket or makes a request.
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const frames = [];
const logs = [];
const alertReads = [];
const historyReads = [];
const events = [];
const channel = {
    connect(path) {
        assert.equal(path, "/private/observer.sock");
        events.push("connected");
    },
    shutdownOutput() { events.push("output_closed"); },
    close() { events.push("closed"); },
};
const charset = "UTF-8";
class RecordAlert {
    constructor(value) { this.value = value; }
    getAlertId() { return this.value.id; }
    getPluginId() { return this.value.pluginId; }
    getEvidence() { return this.value.evidence; }
    getHistoryId() { return this.value.historyId; }
}
class Alert {
    constructor(record) {
        this.record = record;
        // Alert(RecordAlert) in ZAP 2.17 constructs HistoryReference(record.getHistoryId()).
        historyReads.push(record.getHistoryId());
        this.message = input.history[String(record.getHistoryId())];
    }
    getAlertId() { return this.record.getAlertId(); }
    getPluginId() { return this.record.getPluginId(); }
    getEvidence() { return this.record.getEvidence(); }
    getUri() { return this.record.value.uri; }
    getMessage() {
        if (this.message === undefined) return null;
        const body = this.message;
        return {getResponseBody() { return {toString() { return body; }}; }};
    }
}
const table = {
    read(id) {
        assert.ok(Number.isInteger(id));
        alertReads.push(id);
        const record = input.alerts[String(id)];
        return record === undefined ? null : new RecordAlert(record);
    },
};
const types = {
    "java.nio.file.Files": {
        size(path) {
            assert.equal(path, "/zap/wrk/zap-report.json");
            return Buffer.byteLength(JSON.stringify(input.report));
        },
        readString(path, encoding) {
            assert.equal(path, "/zap/wrk/zap-report.json");
            assert.equal(encoding, charset);
            return JSON.stringify(input.report);
        },
    },
    "java.nio.file.Path": {of(path) { return path; }},
    "java.nio.channels.Channels": {
        newOutputStream(value) { assert.equal(value, channel); return value; },
        newInputStream(value) { assert.equal(value, channel); return value; },
    },
    "java.nio.channels.SocketChannel": {
        open(family) { assert.equal(family, "UNIX"); return channel; },
    },
    "java.net.StandardProtocolFamily": {UNIX: "UNIX"},
    "java.net.UnixDomainSocketAddress": {of(path) { return path; }},
    "java.io.OutputStreamWriter": class {
        constructor(stream, encoding) {
            assert.equal(stream, channel);
            assert.equal(encoding, charset);
        }
        write(line) {
            assert.ok(line.endsWith("\n"));
            frames.push(JSON.parse(line));
        }
        flush() {}
    },
    "java.io.InputStreamReader": class {
        constructor(stream, encoding) {
            assert.equal(stream, channel);
            assert.equal(encoding, charset);
        }
    },
    "java.io.BufferedReader": class {
        readLine() {
            assert.equal(events.at(-1), "output_closed");
            events.push("acknowledged");
            return "captured";
        }
    },
    "java.nio.charset.StandardCharsets": {UTF_8: charset},
    "java.lang.System": {
        getenv(name) {
            assert.equal(name, "INSIGHT_ZAP_OBSERVER_SOCKET");
            return "/private/observer.sock";
        },
        nanoTime() { return 0; },
    },
    "org.parosproxy.paros.model.Model": {
        getSingleton() { return {getDb() { return {getTableAlert() { return table; }}; }}; },
    },
    "org.parosproxy.paros.core.scanner.Alert": Alert,
    // Keep the old imports available so a regression exercises the missing method, not an import error.
    "org.zaproxy.zap.extension.alert.ExtensionAlert": {class: "ExtensionAlert"},
    "org.parosproxy.paros.control.Control": {
        getSingleton() {
            return {getExtensionLoader() { return {getExtension() { return {}; }}; }};
        },
    },
};
vm.runInNewContext(input.script, {
    Java: {type(name) { assert.ok(Object.hasOwn(types, name), "Unsupported Java type"); return types[name]; }},
    print(value) { logs.push(String(value)); },
}, {timeout: 2000, codeGeneration: {strings: false, wasm: false}});
process.stdout.write(JSON.stringify({frames, logs, alertReads, historyReads, events}));
