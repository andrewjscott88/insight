// ADR 0054. Only finite, reviewed commands and precompiled templates run. There is no eval fallback.
window.insightCsp = Object.freeze({
  install(Vue) {
    const templates = insightCspTemplates(Vue);
    Vue.registerRuntimeCompiler((template) => {
      const render = templates.get(template);
      if (!render) throw new Error('Unreviewed UI template. Rebuild and review the CSP assets.');
      render._rc = true;
      return render;
    });

    const prepareElement = replaceUndefinedAttributes;
    replaceUndefinedAttributes = (element) => {
      prepareElement(element);
      // Insight does not use dynamic property expressions, JavaScript handlers or dynamic slot templates.
      // Refuse newly-introduced ones before NiceGUI's generic evaluator can see them.
      if (Object.keys(element.props).some((key) => key.startsWith(':')) ||
          element.events.some((event) => event.js_handler) ||
          Object.values(element.slots).some((slot) => slot.template)) {
        throw new Error('Unreviewed dynamic UI expression. Use a fixed CSP command.');
      }
    };

    runJavascript = (code, requestId) => {
      Promise.resolve().then(() => {
        const command = insightCspCommands.get(code.trim());
        if (command) return command();
        const method = /^return runMethod\((\d+), ("(?:[^"\\]|\\.)*"), (\[[\s\S]*\])\)$/.exec(code);
        if (method) {
          const name = JSON.parse(method[2]);
          const args = JSON.parse(method[3]);
          if (!['focus', 'updateValue'].includes(name) || !Array.isArray(args) || args.length !== 0)
            throw new Error('Unreviewed UI method.');
          return runMethod(Number(method[1]), name, args);
        }
        // NiceGUI's clipboard helper wraps JSON data in this fixed source shape. Parse the data only.
        const clipboard = /^\s*if \(navigator\.clipboard\) \{\s*navigator\.clipboard\.writeText\(([\s\S]+)\)\s*\}\s*else \{\s*console\.error\('Clipboard API is only available in secure contexts \(HTTPS or localhost\)\.'\)\s*\}\s*$/.exec(code);
        if (clipboard) {
          const value = JSON.parse(clipboard[1]);
          if (typeof value !== 'string' || value.length > 100000) throw new Error('Invalid clipboard data.');
          return navigator.clipboard?.writeText(value);
        }
        throw new Error('Unreviewed browser command. Rebuild and review the CSP assets.');
      }).then((result) => {
        if (requestId) window.socket.emit('javascript_response', {
          request_id: requestId, client_id: window.clientId, result,
        });
      }).catch((error) => {
        console.error(error);
        if (requestId) window.socket.emit('javascript_response', {
          request_id: requestId, client_id: window.clientId, result: null,
        });
      });
    };
  },
});
