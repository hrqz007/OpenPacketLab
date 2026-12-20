<script lang="ts" module>
  export interface TermSession {
    buffer: string;
    busy: boolean;
    readonly hidden: boolean;
    history: string[];
    prompt(): string;
    input(line: string): void;
    attach(out: (s: string) => void): void;
    detach(): void;
    abort(): void;
    help?(text: string): string;
    complete?(text: string): string;
    end?(): void;
    write(s: string): void;
    onClear?: () => void;
  }
</script>

<script lang="ts">
  import { onMount, tick } from "svelte";
  import { prefs } from "../prefs.svelte";
  import { app } from "../state.svelte";
  import { layout } from "../layout.svelte";

  let { session }: { session: TermSession } = $props();
  let text = $state("");
  let typed = $state("");
  let caret = $state(0);
  let input: HTMLInputElement;
  let scroller: HTMLDivElement;
  let histIdx = -1;
  let queue: string[] = [];

  onMount(() => {
    text = session.buffer;
    session.attach((s) => {
      text = session.buffer;
      void s;
      queueMicrotask(scrollDown);
      if (!session.busy && queue.length) setTimeout(drain, 0);
    });
    session.onClear = () => (text = "");
    focus();
    const t = setTimeout(focus, 60);
    scrollDown();
    return () => {
      clearTimeout(t);
      session.detach();
    };
  });

  // Keep the view fresh as simulated time produces output.
  $effect(() => {
    void app.tick;
    if (text.length !== session.buffer.length) {
      text = session.buffer;
      queueMicrotask(scrollDown);
    }
  });

  function scrollDown() {
    if (scroller) scroller.scrollTop = scroller.scrollHeight;
  }

  export function focus() {
    input?.focus({ preventScroll: true });
  }

  function submit(line: string, fromPaste = false) {
    app.termOp(session, "input", line);
    // A queued line must not discard the unsubmitted tail of a paste.
    if (!fromPaste) {
      typed = "";
      caret = 0;
    }
    histIdx = -1;
    text = session.buffer;
    queueMicrotask(scrollDown);
  }

  function drain() {
    while (queue.length && !session.busy) submit(queue.shift()!, true);
  }

  function onKey(e: KeyboardEvent) {
    const busy = session.busy;
    if ((e.ctrlKey && (e.key === "c" || e.key === "C")) || (e.ctrlKey && e.shiftKey && e.key === "^")) {
      if (busy || !window.getSelection()?.toString()) {
        e.preventDefault();
        app.termOp(session, "abort");
        queue = [];
        if (!busy && typed) {
          session.write(`${typed}^C\n${session.prompt()}`);
          typed = "";
          caret = 0;
        }
        text = session.buffer;
      }
      return;
    }
    if (e.ctrlKey && (e.key === "z" || e.key === "Z")) {
      e.preventDefault();
      if (session.end) app.termOp(session, "end");
      typed = "";
      text = session.buffer;
      return;
    }
    if (busy) {
      e.preventDefault();
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      submit(typed);
    } else if (e.key === "Tab") {
      e.preventDefault();
      if (session.complete) {
        typed = session.complete(typed);
        caret = typed.length;
      }
    } else if (e.key === "?" && session.help && !session.hidden) {
      e.preventDefault();
      session.write(`${typed}?\n${session.help(typed)}${session.prompt()}`);
      text = session.buffer;
      queueMicrotask(scrollDown);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      const h = session.history;
      if (!h.length) return;
      histIdx = histIdx < 0 ? h.length - 1 : Math.max(0, histIdx - 1);
      typed = h[histIdx];
      caret = typed.length;
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      const h = session.history;
      if (histIdx < 0) return;
      histIdx++;
      if (histIdx >= h.length) {
        histIdx = -1;
        typed = "";
      } else typed = h[histIdx];
      caret = typed.length;
    } else if (e.key === "l" && e.ctrlKey) {
      e.preventDefault();
      session.buffer = session.prompt();
      text = session.buffer;
    }
    requestAnimationFrame(() => (caret = input?.selectionStart ?? typed.length));
  }

  async function onPaste(e: ClipboardEvent) {
    const data = e.clipboardData?.getData("text") ?? "";
    if (!/[\r\n]/.test(data)) return;
    e.preventDefault();
    // Read the live selection: the painted caret can lag a mouse or keyboard selection.
    const start = input.selectionStart ?? caret;
    const end = input.selectionEnd ?? start;
    const lines = data.split(/\r\n?|\n/);
    const last = lines.pop() ?? "";
    lines[0] = typed.slice(0, start) + lines[0];
    for (const line of lines) queue.push(line);
    typed = last + typed.slice(end);
    caret = last.length;
    drain();
    await tick();
    input?.setSelectionRange(caret, caret);
  }

  // Touch keyboards have no Tab, arrows or Ctrl, and many send "?" without a
  // usable keydown: a key row above the keyboard stands in for them.
  function press(key: string, ctrl = false) {
    onKey({ key, ctrlKey: ctrl, shiftKey: false, metaKey: false, preventDefault() {} } as KeyboardEvent);
    if (key !== "Enter") requestAnimationFrame(() => input?.setSelectionRange(typed.length, typed.length));
    focus();
  }

  function onInput(e: Event) {
    const data = (e as InputEvent).data;
    if (data === "?" && typed.endsWith("?") && session.help && !session.hidden && !session.busy) {
      typed = typed.slice(0, -1);
      return press("?");
    }
    caret = input.selectionStart ?? typed.length;
  }

  const keys: { label: string; key: string; ctrl?: boolean; title: string }[] = [
    { label: "Tab", key: "Tab", title: "Complete the command" },
    { label: "?", key: "?", title: "Help for what you typed" },
    { label: "↑", key: "ArrowUp", title: "Previous command" },
    { label: "↓", key: "ArrowDown", title: "Next command" },
    { label: "^C", key: "c", ctrl: true, title: "Stop (Ctrl+C)" },
    { label: "^Z", key: "z", ctrl: true, title: "Back to privileged mode (Ctrl+Z)" },
  ];

  const shown = $derived(session.hidden ? "" : typed);
  const display = $derived(text.length > 120000 ? text.slice(-100000) : text);
</script>

<!-- svelte-ignore a11y_click_events_have_key_events -->
<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="termwrap">
<div class="terminal scroll" bind:this={scroller} onclick={() => !window.getSelection()?.toString() && focus()} style:font-size="{prefs.terminalFontSize}px">
  <pre>{display}{#if !session.busy}<span class="typed">{shown.slice(0, caret)}<span class="caret"></span>{shown.slice(caret)}</span>{/if}</pre>
  <input
    bind:this={input}
    bind:value={typed}
    class="hidden-input"
    autocomplete="off"
    autocapitalize="off"
    autocorrect="off"
    spellcheck="false"
    enterkeyhint="send"
    aria-label="Terminal input"
    onkeydown={onKey}
    oninput={onInput}
    onpaste={onPaste}
  />
</div>
{#if layout.coarse}
  <div class="keys" role="toolbar" aria-label="Terminal keys">
    {#each keys as k}
      <button title={k.title} onpointerdown={(e) => e.preventDefault()} onclick={() => press(k.key, k.ctrl)}>{k.label}</button>
    {/each}
    <button class="enter" title="Run the command" onpointerdown={(e) => e.preventDefault()} onclick={() => press("Enter")}>⏎</button>
  </div>
{/if}
</div>

<style>
  .termwrap {
    height: 100%;
    display: flex;
    flex-direction: column;
    min-height: 0;
  }
  .keys {
    flex: none;
    display: flex;
    gap: 6px;
    padding: 6px 8px;
    background: var(--surface-solid);
    border-top: 0.5px solid var(--separator);
    overflow-x: auto;
  }
  .keys button {
    flex: 1 0 auto;
    min-width: 44px;
    height: 38px;
    border: none;
    border-radius: 8px;
    background: var(--control);
    box-shadow: var(--shadow-sm);
    font: 600 15px var(--mono);
    color: var(--label);
  }
  .keys button:active {
    background: var(--fill-strong);
  }
  .keys .enter {
    background: var(--accent);
    color: #fff;
  }
  .terminal {
    position: relative;
    flex: 1;
    min-height: 0;
    background: var(--terminal-bg);
    color: var(--terminal-fg);
    padding: 10px 12px;
    font-family: var(--mono);
    line-height: 1.4;
    cursor: text;
  }
  pre {
    margin: 0;
    font: inherit;
    white-space: pre-wrap;
    word-break: break-word;
    user-select: text;
    -webkit-user-select: text;
  }
  .caret {
    display: inline-block;
    width: 0.6em;
    height: 1.15em;
    margin-bottom: -0.2em;
    background: var(--accent);
    opacity: 0.85;
    animation: blink 1.1s steps(1) infinite;
  }
  .terminal:not(:focus-within) .caret {
    background: transparent;
    outline: 1px solid var(--secondary);
    animation: none;
  }
  @keyframes blink {
    50% {
      opacity: 0;
    }
  }
  .hidden-input {
    position: absolute;
    left: -9999px;
    top: 0;
    opacity: 0;
    width: 10px;
  }
</style>
