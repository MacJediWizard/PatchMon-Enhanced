import { ShieldCheck } from "lucide-react";
import { GlobalSecuritySettings } from "../../components/security/GlobalSecuritySettings";

// Settings > Security watchdog: extra config files every host with the
// configs check watches (each host can add its own on its Security tab),
// and the scoring and baseline tuning.
export default function SecuritySettings() {
	return (
		<div className="space-y-6">
			<div>
				<h1 className="flex items-center gap-2 text-2xl font-semibold text-secondary-900 dark:text-white">
					<ShieldCheck className="h-6 w-6" />
					Security watchdog
				</h1>
				<p className="mt-1 text-sm text-secondary-600 dark:text-secondary-300">
					The config files check hashes a built-in list of system files on every
					host where it is on. Add your own files here to watch them on every
					host; a change raises a "Config file changed" event. Hosts can add
					more on their Security tab. Turn the watchdog and its checks on for
					many hosts at once on the Security page, Settings tab.
				</p>
			</div>
			<GlobalSecuritySettings />
		</div>
	);
}
