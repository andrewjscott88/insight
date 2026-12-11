/* Read-only Automation Framework observer. No requests, alert edits or response files. */
(function () {
    "use strict";
    const Files = Java.type("java.nio.file.Files");
    const Path = Java.type("java.nio.file.Path");
    const Channels = Java.type("java.nio.channels.Channels");
    const SocketChannel = Java.type("java.nio.channels.SocketChannel");
    const StandardProtocolFamily = Java.type("java.net.StandardProtocolFamily");
    const UnixDomainSocketAddress = Java.type("java.net.UnixDomainSocketAddress");
    const BufferedReader = Java.type("java.io.BufferedReader");
    const InputStreamReader = Java.type("java.io.InputStreamReader");
    const OutputStreamWriter = Java.type("java.io.OutputStreamWriter");
    const StandardCharsets = Java.type("java.nio.charset.StandardCharsets");
    const System = Java.type("java.lang.System");
    const Model = Java.type("org.parosproxy.paros.model.Model");
    const Alert = Java.type("org.parosproxy.paros.core.scanner.Alert");
    let channel = null;
    let stage = "report";
    try {
        const reportPath = Path.of("/zap/wrk/zap-report.json");
        if (Files.size(reportPath) > 16_000_000) {
            throw new Error("report limit");
        }
        const report = JSON.parse(String(Files.readString(reportPath, StandardCharsets.UTF_8)));
        if (report === null || !Array.isArray(report.site)) {
            throw new Error("unsupported report structure");
        }
        const instances = [];
        for (const site of report.site) {
            if (site === null || !Array.isArray(site.alerts)) {
                throw new Error("unsupported site structure");
            }
            for (const alert of site.alerts) {
                if (alert === null || !/^[0-9]{1,9}$/.test(String(alert.pluginid)) ||
                        !Array.isArray(alert.instances)) {
                    throw new Error("unsupported alert structure");
                }
                if (String(alert.pluginid) === "10062") {
                    if (Number(alert.count) !== alert.instances.length) {
                        throw new Error("incomplete reported instances");
                    }
                    for (const instance of alert.instances) {
                        instances.push(instance);
                    }
                }
            }
        }
        const path = System.getenv("INSIGHT_ZAP_OBSERVER_SOCKET");
        if (path === null || instances.length > 1_000_000) {
            throw new Error("observer unavailable");
        }
        stage = "transport";
        channel = SocketChannel.open(StandardProtocolFamily.UNIX);
        channel.connect(UnixDomainSocketAddress.of(path));
        const writer = new OutputStreamWriter(Channels.newOutputStream(channel), StandardCharsets.UTF_8);
        const send = function (record) {
            writer.write(JSON.stringify(record) + "\n");
            writer.flush();
        };
        send({type: "start", observed_alerts: instances.length});
        const alerts = Model.getSingleton().getDb().getTableAlert();
        const began = System.nanoTime();
        stage = "history";
        for (let i = 0; i < Math.min(instances.length, 10); i++) {
            if (System.nanoTime() - began > 10_000_000_000) {
                throw new Error("observer deadline");
            }
            const instance = instances[i];
            const row = {type: "record", ordinal: i + 1, route: "other"};
            try {
                const id = String(instance.id);
                if (!/^[0-9]{1,9}$/.test(id)) {
                    throw new Error("invalid alert id");
                }
                // ZAP 2.17 AlertAPI uses this exact-ID path. ExtensionAlert.getAlert requires 2.18.
                // Check the record before Alert(RecordAlert) resolves its original history reference.
                const record = alerts.read(Number(id));
                if (record === null || record.getAlertId() !== Number(id) || record.getPluginId() !== 10062 ||
                        String(record.getEvidence()) !== String(instance.evidence)) {
                    throw new Error("alert mismatch");
                }
                const alert = new Alert(record);
                const uri = alert.getUri();
                row.route = /^https?:\/\/[^/?#]+\/(?:[?#]|$)/.test(String(uri)) ? "root_path" : "other";
                const evidence = String(alert.getEvidence());
                if (evidence.length > 128) {
                    row.reason = "unsupported_evidence";
                } else {
                    const message = alert.getMessage();
                    if (message === null) {
                        row.reason = "missing_history";
                    } else {
                        const body = String(message.getResponseBody().toString());
                        if (body.length > 1_000_000) {
                            row.reason = "response_limit";
                        } else {
                            row.body = body;
                            row.evidence = evidence;
                        }
                    }
                }
            } catch (_error) {
                delete row.body;
                delete row.evidence;
                row.reason = "history_read_error";
            }
            send(row);
        }
        send({type: "end"});
        channel.shutdownOutput();
        stage = "acknowledgement";
        const reader = new BufferedReader(new InputStreamReader(
            Channels.newInputStream(channel), StandardCharsets.UTF_8));
        if (String(reader.readLine()) !== "captured") {
            throw new Error("observer not acknowledged");
        }
    } catch (_error) {
        // A separate required gate checks the sanitized capture. Never log exception or response text.
        print("Insight baseline original-response observer unavailable at " + stage + ".");
    } finally {
        if (channel !== null) {
            try { channel.close(); } catch (_error) { /* no raw error output */ }
        }
    }
}());
