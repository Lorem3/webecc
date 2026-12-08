export function showSwitchBookmarkDialog(opts: {
  title: string;
  reason: string;
  body: string;
  action: string;
  later: string;
  phraseLabel: string;
  emptyPhrase: string;
  working: string;
  needPhrase: boolean;
  onSwitch: (phrase: string) => Promise<void>;
  onLater: () => void;
  /** Runs synchronously inside the click, before any await, so Google can open its window. */
  prepare?: () => void;
}): void {
  if (document.getElementById("upgradeBookmarkDialog")) return;
  const overlay = document.createElement("div");
  overlay.id = "upgradeBookmarkDialog";
  overlay.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,0.45);display:flex;align-items:center;justify-content:center;z-index:10000;";
  const box = document.createElement("div");
  box.style.cssText = "background:#fff;border-radius:12px;padding:1.25rem;max-width:440px;width:90%;box-shadow:0 8px 32px rgba(0,0,0,0.2);";
  const title = document.createElement("h3");
  title.textContent = opts.title;
  title.style.cssText = "margin:0 0 0.75rem;font-size:1.05rem;";
  const reason = document.createElement("p");
  reason.textContent = opts.reason;
  reason.style.cssText = "margin:0 0 0.75rem;line-height:1.5;color:#333;";
  const desc = document.createElement("p");
  desc.textContent = opts.body;
  desc.style.cssText = "margin:0 0 1rem;line-height:1.5;color:#333;";
  const status = document.createElement("p");
  status.id = "upgradeDriveStatus";
  status.style.cssText = "min-height:1.25rem;margin:0 0 0.75rem;color:#6a4b00;font-size:0.875rem;";
  let input: HTMLInputElement | null = null;
  if (opts.needPhrase) {
    input = document.createElement("input");
    input.type = "password";
    input.placeholder = opts.phraseLabel;
    input.autocomplete = "current-password";
    input.style.cssText = "width:100%;box-sizing:border-box;padding:0.6rem 0.75rem;border:1px solid #ccc;border-radius:8px;margin-bottom:0.75rem;font-size:1rem;";
  }
  const row = document.createElement("div");
  row.style.cssText = "display:flex;gap:0.75rem;justify-content:flex-end;";
  const later = document.createElement("button");
  later.type = "button";
  later.textContent = opts.later;
  later.style.cssText = "padding:0.55rem 1rem;border:1px solid #ccc;border-radius:8px;background:#fff;cursor:pointer;";
  const go = document.createElement("button");
  go.type = "button";
  go.id = "upgradeBookmarkBtn";
  go.textContent = opts.action;
  go.style.cssText = "padding:0.55rem 1rem;border:none;border-radius:8px;background:#c47d00;color:#fff;font-weight:600;cursor:pointer;";
  later.onclick = () => {
    overlay.remove();
    opts.onLater();
  };
  const run = () => {
    const phrase = input?.value.trim() || "";
    if (opts.needPhrase && !phrase) {
      status.textContent = opts.emptyPhrase;
      input?.focus();
      return;
    }
    go.disabled = true;
    later.disabled = true;
    status.textContent = opts.working;
    try {
      opts.prepare?.();
    } catch (error) {
      go.disabled = false;
      later.disabled = false;
      status.textContent = error instanceof Error ? error.message : String(error);
      return;
    }
    void opts.onSwitch(phrase).catch((error: unknown) => {
      go.disabled = false;
      later.disabled = false;
      status.textContent = error instanceof Error ? error.message : String(error);
    });
  };
  go.onclick = run;
  input?.addEventListener("keydown", (event) => {
    if (event.key === "Enter") run();
  });
  box.append(title, reason, desc);
  if (input) box.append(input);
  row.append(later, go);
  box.append(status, row);
  overlay.append(box);
  document.body.append(overlay);
  input?.focus();
}

export function showUpgradeReminder(text: string, action: string, onOpen: () => void): void {
  if (document.getElementById("upgradeBookmark") || document.getElementById("upgradeBookmarkDialog")) return;
  const box = document.createElement("div");
  box.id = "upgradeBookmark";
  box.style.cssText = "margin:0 0 1rem;padding:0.75rem 1rem;background:#fff8e6;border:1px solid #e6c200;border-radius:8px;color:#6a4b00;";
  const p = document.createElement("p");
  p.style.margin = "0 0 0.75rem";
  p.textContent = text;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = action;
  btn.style.cssText = "background:#c47d00;color:#fff;border:none;border-radius:8px;padding:0.6rem 1rem;font-weight:600;cursor:pointer;";
  btn.onclick = () => {
    box.remove();
    onOpen();
  };
  box.append(p, btn);
  const contain = document.querySelector(".contain");
  const h1 = contain?.querySelector("h1");
  if (contain && h1) contain.insertBefore(box, h1.nextSibling);
  else contain?.prepend(box);
}
