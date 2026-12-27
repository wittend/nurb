import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { CollapsibleBanner } from "@nurb/ui";
import type { PlatformCapabilities } from "./platform";

// Ubuntu ships the profile that lets bubblewrap work, and leaves it switched off.
const ALLOW_ON_UBUNTU = `sudo apt install apparmor-profiles
sudo cp /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/
sudo systemctl reload apparmor`;

/** Said for as long as it is true, so it folds and never dismisses: on a Linux
 * machine without a usable bubblewrap, nothing confines the agents. */
export default function SandboxNotice() {
  const [problem, setProblem] = useState<PlatformCapabilities["agentSandboxProblem"]>(null);
  useEffect(() => {
    let active = true;
    invoke<PlatformCapabilities>("platform_info")
      .then((value) => { if (active) setProblem(value.agentSandboxProblem); })
      .catch(() => {});
    return () => { active = false; };
  }, []);
  if (!problem) return null;
  return (
    <CollapsibleBanner
      tone="warn"
      dismissible={false}
      title="Your AI runs without a sandbox"
      description={
        problem === "missing"
          ? "It can change any file you can. Install the bubblewrap package, then reopen nurb. On Ubuntu or Debian, run this in a terminal:"
          : "It can change any file you can. bubblewrap is installed, but your system doesn't let it make a sandbox. On Ubuntu, run this in a terminal, then reopen nurb. On other systems, allow unprivileged user namespaces."
      }
    >
      <pre className="mt-2 overflow-x-auto rounded-[6px] border border-line bg-raised p-2 text-[12px] leading-5 text-ink select-text">
        {problem === "missing" ? "sudo apt install bubblewrap" : ALLOW_ON_UBUNTU}
      </pre>
    </CollapsibleBanner>
  );
}
