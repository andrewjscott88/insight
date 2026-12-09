// Generated from NiceGUI templates using its bundled Vue compiler. Both are MIT licensed.
// See NOTICE. Regenerate with scripts/build_csp_assets.py; do not edit.
window.insightCspTemplates = (_Vue) => new Map([
  ["\n    <q-dialog @show=\"addClass\" @hide=\"removeClass\">\n      <slot />\n    </q-dialog>\n  ", function render(_ctx, _cache) {
  with (_ctx) {
    const { renderSlot: _renderSlot, resolveComponent: _resolveComponent, withCtx: _withCtx, openBlock: _openBlock, createBlock: _createBlock } = _Vue

    const _component_q_dialog = _resolveComponent("q-dialog")

    return (_openBlock(), _createBlock(_component_q_dialog, {
      onShow: addClass,
      onHide: removeClass
    }, {
      default: _withCtx(() => [_renderSlot($slots, "default")]),
      _: 3
    }, 8, ["onShow", "onHide"]))
  }
}],
  ["\n    <q-expansion-item ref=\"qRef\">\n      <template v-for=\"(_, name) in nonDefaultSlots\" :key=\"name\" v-slot:[name]=\"slotProps\">\n        <slot :name=\"name\" v-bind=\"slotProps || {}\" />\n      </template>\n      <div class=\"nicegui-expansion-content\">\n        <slot></slot>\n      </div>\n    </q-expansion-item>\n  ", function render(_ctx, _cache) {
  with (_ctx) {
    const { normalizeProps: _normalizeProps, guardReactiveProps: _guardReactiveProps, renderSlot: _renderSlot, createElementVNode: _createElementVNode, resolveComponent: _resolveComponent, withCtx: _withCtx, renderList: _renderList, createSlots: _createSlots, openBlock: _openBlock, createBlock: _createBlock } = _Vue

    const _component_q_expansion_item = _resolveComponent("q-expansion-item")

    return (_openBlock(), _createBlock(_component_q_expansion_item, { ref: "qRef" }, _createSlots({
      default: _withCtx(() => [_createElementVNode("div", { class: "nicegui-expansion-content" }, [_renderSlot($slots, "default")])]),
      _: 2
    }, [_renderList(nonDefaultSlots, (_, name) => {
      return {
        name: name,
        fn: _withCtx((slotProps) => [_renderSlot($slots, name, _normalizeProps(_guardReactiveProps(slotProps || {})))])
      }
    })]), 1536))
  }
}],
  ["\n    <q-input\n      ref=\"qRef\"\n      v-bind=\"$attrs\"\n      v-model=\"inputValue\"\n      :shadow-text=\"shadowText\"\n      @keydown.tab=\"perform_autocomplete\"\n      :list=\"id + '-datalist'\"\n    >\n      <template v-for=\"(_, slot) in $slots\" v-slot:[slot]=\"slotProps\">\n        <slot :name=\"slot\" v-bind=\"slotProps || {}\" />\n      </template>\n    </q-input>\n    <datalist v-if=\"withDatalist\" :id=\"id + '-datalist'\">\n      <option v-for=\"option in this._autocomplete\" :value=\"option\"></option>\n    </datalist>\n  ", function render(_ctx, _cache) {
  with (_ctx) {
    const { normalizeProps: _normalizeProps, guardReactiveProps: _guardReactiveProps, renderSlot: _renderSlot, resolveComponent: _resolveComponent, withKeys: _withKeys, mergeProps: _mergeProps, withCtx: _withCtx, renderList: _renderList, createSlots: _createSlots, createVNode: _createVNode, Fragment: _Fragment, openBlock: _openBlock, createElementBlock: _createElementBlock, createCommentVNode: _createCommentVNode } = _Vue

    const _component_q_input = _resolveComponent("q-input")

    return (_openBlock(), _createElementBlock(_Fragment, null, [_createVNode(_component_q_input, _mergeProps({ ref: "qRef" }, $attrs, {
      modelValue: inputValue,
      "onUpdate:modelValue": $event => ((inputValue) = $event),
      "shadow-text": shadowText,
      onKeydown: _withKeys(perform_autocomplete, ["tab"]),
      list: id + '-datalist'
    }), _createSlots({ _: 2 }, [_renderList($slots, (_, slot) => {
      return {
        name: slot,
        fn: _withCtx((slotProps) => [_renderSlot($slots, slot, _normalizeProps(_guardReactiveProps(slotProps || {})))])
      }
    })]), 1040, ["modelValue", "onUpdate:modelValue", "shadow-text", "onKeydown", "list"]), withDatalist
      ? (_openBlock(), _createElementBlock("datalist", {
          key: 0,
          id: id + '-datalist'
        }, [(_openBlock(true), _createElementBlock(_Fragment, null, _renderList(this._autocomplete, (option) => {
          return (_openBlock(), _createElementBlock("option", { value: option }, null, 8, ["value"]))
        }), 256))], 8, ["id"]))
      : _createCommentVNode("", true)], 64))
  }
}],
  ["<a :href=\"computed_href\" :target=\"target\"><slot></slot></a>", function render(_ctx, _cache) {
  with (_ctx) {
    const { renderSlot: _renderSlot, openBlock: _openBlock, createElementBlock: _createElementBlock } = _Vue

    return (_openBlock(), _createElementBlock("a", {
      href: computed_href,
      target: target
    }, [_renderSlot($slots, "default")], 8, ["href", "target"]))
  }
}],
  ["<slot></slot>", function render(_ctx, _cache) {
  with (_ctx) {
    const { renderSlot: _renderSlot } = _Vue

    return _renderSlot($slots, "default")
  }
}],
  ["\n    <q-select\n      ref=\"qRef\"\n      :options=\"filteredOptions\"\n      @filter=\"filterFn\"\n      @popup-show=\"addClass\"\n      @popup-hide=\"removeClass\"\n      @input-value=\"forwardInputValue\"\n      @update:model-value=\"forwardModelValue\"\n    >\n      <template v-for=\"(_, slot) in $slots\" v-slot:[slot]=\"slotProps\">\n        <slot :name=\"slot\" v-bind=\"slotProps || {}\" />\n      </template>\n    </q-select>\n  ", function render(_ctx, _cache) {
  with (_ctx) {
    const { normalizeProps: _normalizeProps, guardReactiveProps: _guardReactiveProps, renderSlot: _renderSlot, resolveComponent: _resolveComponent, withCtx: _withCtx, renderList: _renderList, createSlots: _createSlots, openBlock: _openBlock, createBlock: _createBlock } = _Vue

    const _component_q_select = _resolveComponent("q-select")

    return (_openBlock(), _createBlock(_component_q_select, {
      ref: "qRef",
      options: filteredOptions,
      onFilter: filterFn,
      onPopupShow: addClass,
      onPopupHide: removeClass,
      onInputValue: forwardInputValue,
      "onUpdate:modelValue": forwardModelValue
    }, _createSlots({ _: 2 }, [_renderList($slots, (_, slot) => {
      return {
        name: slot,
        fn: _withCtx((slotProps) => [_renderSlot($slots, slot, _normalizeProps(_guardReactiveProps(slotProps || {})))])
      }
    })]), 1032, ["options", "onFilter", "onPopupShow", "onPopupHide", "onInputValue", "onUpdate:modelValue"]))
  }
}],
]);
