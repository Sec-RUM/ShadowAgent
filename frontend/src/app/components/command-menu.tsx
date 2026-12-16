"use client";

import { useState } from "react";
import { CornerDownLeft, Search } from "lucide-react";
import { findViews, type ViewItem } from "../navigation";
import type { ViewKey } from "../types";
import { Dialog } from "./dialog";

export function CommandMenu({ items, onSelect, onClose }: {
  items: ViewItem[];
  onSelect: (view: ViewKey) => void;
  onClose: () => void;
}) {
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const results = findViews(items, query);
  function move(next: number) {
    if (!results.length) return;
    const target = (next + results.length) % results.length;
    setIndex(target);
    document.getElementById("jump-" + target)?.scrollIntoView({ block: "nearest" });
  }
  return (
    <Dialog label="快速跳转" className="command-dialog" onClose={onClose}>
      <div className="command-field">
        <Search aria-hidden />
        <input data-initial-focus role="combobox" aria-label="搜索页面" placeholder="输入页面名称或关键词"
          autoComplete="off" aria-expanded="true" aria-controls="jump-list" aria-autocomplete="list"
          aria-activedescendant={results[index] ? "jump-" + index : undefined}
          value={query} onChange={(event) => { setQuery(event.target.value); setIndex(0); }}
          onKeyDown={(event) => {
            if (event.nativeEvent.isComposing) return;
            if (event.key === "ArrowDown" || event.key === "ArrowUp") {
              event.preventDefault();
              move(index + (event.key === "ArrowDown" ? 1 : -1));
            } else if (event.key === "Enter" && results[index]) {
              event.preventDefault();
              onSelect(results[index].id);
            }
          }} />
        <button type="button" onClick={onClose} aria-label="关闭快速跳转"><kbd>Esc</kbd></button>
      </div>
      <div id="jump-list" role="listbox" aria-label="匹配页面">
        {results.map((item, i) => (
          <button key={item.id} id={"jump-" + i} type="button" role="option" aria-selected={index === i}
            tabIndex={-1} onPointerMove={() => setIndex(i)} onClick={() => onSelect(item.id)}>
            <item.icon aria-hidden />{item.title}<small>{item.group}</small>
            {index === i ? <CornerDownLeft aria-hidden /> : null}
          </button>
        ))}
      </div>
      {!results.length && <p role="status">没有匹配的页面，试试其他关键词。</p>}
    </Dialog>
  );
}
