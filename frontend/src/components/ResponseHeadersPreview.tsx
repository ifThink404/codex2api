import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import type { ResponseHeaderEntry } from "../lib/codexConnectionTest";

export default function ResponseHeadersPreview({ title, headers, omitted, turnStateLength }: {
  title: string;
  headers?: ResponseHeaderEntry[];
  omitted?: boolean;
  turnStateLength?: number;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  if (!headers?.length && !omitted) return null;
  return <div className="rounded-lg border border-border/70">
    <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
      className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium hover:bg-muted/40">
      <span>{title}</span>
      <span className="rounded bg-muted px-1.5 text-[10px] tabular-nums">{headers?.length ?? 0}</span>
      {omitted && <span className="text-amber-600">{t("accounts.testDiagHeadersOmittedShort")}</span>}
      <ChevronDown className={"ml-auto size-3.5 shrink-0 transition-transform " + (open ? "rotate-180" : "")} />
    </button>
    {open && <div className="border-t border-border/70">
      <p className="px-3 py-2 text-xs text-muted-foreground">{t("accounts.testDiagHeadersHint")}</p>
      {omitted && <p className="px-3 pb-2 text-xs text-amber-600">{t("accounts.testDiagHeadersOmitted")}</p>}
      <div className="max-h-64 overflow-auto">
        <table className="w-full table-fixed text-left font-mono text-[11px]">
          <tbody>{headers?.map((header, index) => <tr key={header.name + "-" + index} className="border-b border-border/40 last:border-0">
            <th scope="row" className="w-[40%] break-all px-3 py-1.5 align-top font-normal text-muted-foreground">
              {header.name}
              {header.name.toLowerCase() === "x-codex-turn-state" && typeof turnStateLength === "number" &&
                <span className="mt-1 block text-[10px]">{t("usage.turnState.characters", { count: turnStateLength })}</span>}
            </th>
            <td className="whitespace-pre-wrap break-all px-3 py-1.5 align-top">
              {header.value}
              {header.value_hash && <span className="mt-1 block text-[10px] text-muted-foreground">
                {t("accounts.testDiagHeaderFingerprint", { hash: header.value_hash, bytes: header.value_bytes ?? 0 })}
              </span>}
              {header.cookies?.map((cookie, cookieIndex) => <span key={cookie.name + "-" + cookieIndex} className="mt-1 block text-[10px] text-muted-foreground">
                {cookie.name} · {t("accounts.testDiagHeaderFingerprint", { hash: cookie.value_hash, bytes: cookie.value_bytes })}
              </span>)}
              {(header.redacted || header.truncated) && <span className="mt-1 block font-sans text-[10px] text-muted-foreground">
                {[header.redacted && t("accounts.testDiagHeaderRedacted"), header.truncated && t("accounts.testDiagHeaderTruncated")].filter(Boolean).join(" · ")}
              </span>}
            </td>
          </tr>)}</tbody>
        </table>
      </div>
    </div>}
  </div>;
}
