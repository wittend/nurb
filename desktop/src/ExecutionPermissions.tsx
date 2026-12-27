import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { PlatformCapabilities } from "./platform";

/** Keep the platform's actual execution boundary visible during setup and later. */
export default function ExecutionPermissions() {
  const [capabilities, setCapabilities] = useState<PlatformCapabilities | null>(null);
  useEffect(() => {
    let active = true;
    invoke<PlatformCapabilities>("platform_info")
      .then((value) => { if (active) setCapabilities(value); })
      .catch(() => {});
    return () => { active = false; };
  }, []);
  if (!capabilities || capabilities.workerSandbox !== "none") return null;
  const os = capabilities.os === "windows" ? "Windows" : capabilities.os === "linux" ? "Linux" : "this system";
  return (
    <div className="rounded-[6px] border border-line bg-raised p-3 text-[13px] leading-5 text-ink-soft">
      <p className="font-semibold text-ink">Model permissions</p>
      <p>
        {capabilities.agentSandbox === "none"
          ? `On ${os}, AI agents and model code run with your account's access to files and the network, without asking first. Build models from sources you trust.`
          : `On ${os}, AI agents can read your files but only change your project and their own settings. Model code still runs with your account's access to files and the network when it builds, without asking first. Build models from sources you trust.`}
      </p>
    </div>
  );
}
