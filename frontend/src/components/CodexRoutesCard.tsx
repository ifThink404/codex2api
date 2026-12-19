import { useTranslation } from "react-i18next";
import { SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Select } from "@/components/ui/select";

interface Props {
  nativeEnabled: boolean;
  bpsEnabled: boolean;
  siwcEnabled?: boolean;
  siwcAuthorized?: boolean;
  codexAuthorized?: boolean;
  siwcModelCount?: number;
  siwcTransport?: string;
  onSIWCChange?: (enabled: boolean) => void;
  onSIWCTransportChange?: (value: string) => void;
  onSIWCReauthorize?: () => void;
  onSIWCAgents?: () => void;
  supportsBPS: boolean;
  nativeModelCount: number;
  bpsModelCount: number;
  onNativeChange: (enabled: boolean) => void;
  onBPSChange: (enabled: boolean) => void;
  onConfigureModels: () => void;
}

export default function CodexRoutesCard(props: Props) {
  const { t } = useTranslation();
  const routes = [
    { name: "Codex", enabled: props.nativeEnabled, authorized: props.codexAuthorized !== false, count: props.nativeModelCount, onChange: props.onNativeChange },
    ...(props.supportsBPS ? [{ name: "BPS", enabled: props.bpsEnabled, authorized: props.codexAuthorized !== false, count: props.bpsModelCount, onChange: props.onBPSChange }] : []),
    ...(props.siwcEnabled !== undefined ? [{ name: "SIWC", enabled: props.siwcEnabled, authorized: props.siwcAuthorized !== false, count: props.siwcModelCount ?? 0, onChange: props.onSIWCChange }] : []),
  ];
  return (
    <div className="rounded-xl border border-border/70 bg-card p-4.5 md:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-sm font-semibold">{t("accounts.routesTitle")}</div>
        <Button type="button" variant="outline" size="sm" onClick={props.onConfigureModels}>
          <SlidersHorizontal className="size-3.5" />
          {t("accounts.supportedModelsTitle")}
        </Button>
      </div>
      <div className={`mt-3 grid gap-2 ${props.siwcEnabled !== undefined ? "sm:grid-cols-3" : "sm:grid-cols-2"}`}>
        {routes.map((route) => (
          <div key={route.name} className="flex items-center justify-between gap-4 rounded-lg border border-border/70 bg-muted/15 px-3.5 py-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-sm font-semibold">
                <span className={`size-1.5 rounded-full ${route.enabled ? "bg-emerald-500" : "bg-muted-foreground/40"}`} />
                {route.name}
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                {route.count ? t("accounts.routeModelCount", { count: route.count }) : t("accounts.routeModelsUnrestricted")}
              </p>
            </div>
            <Switch checked={route.enabled} disabled={!route.authorized} onCheckedChange={(enabled) => {
              if (enabled) routes.forEach((other) => { if (other.name !== route.name) other.onChange?.(false); });
              route.onChange?.(enabled);
            }} aria-label={t("accounts.routeEnable", { route: route.name })} />
          </div>
        ))}
      </div>
      <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{t("siwc.routesSummary")}</p>
      {props.codexAuthorized === false && <p className="mt-2 text-xs text-amber-600">{t("siwc.missingCodexOAuth")}</p>}
      {props.siwcEnabled !== undefined && <div className="mt-3 flex flex-wrap gap-2 items-center">
        <span className="text-xs text-muted-foreground">SIWC</span>
        <Select value={props.siwcTransport ?? 'auto'} onValueChange={props.onSIWCTransportChange ?? (() => {})} options={[{value:'auto',label:t('siwc.transportAuto')},{value:'http',label:'HTTP / SSE'},{value:'ws',label:t('siwc.transportWS')}]} />
        {props.onSIWCAgents && <Button type="button" variant="outline" size="sm" onClick={props.onSIWCAgents}>SIWC 智能体</Button>}
        {props.onSIWCReauthorize && <Button type="button" variant="outline" size="sm" onClick={props.onSIWCReauthorize}>{t(props.siwcAuthorized ? 'siwc.reauthorize' : 'siwc.authorize')}</Button>}
      </div>}
      {props.siwcEnabled !== undefined && <p className="mt-2 text-xs text-muted-foreground">{t('siwc.transportHint')}</p>}
    </div>
  );
}
