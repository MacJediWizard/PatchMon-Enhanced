import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { ExtraPathsEditor } from "../../components/security/ExtraPathsEditor";
import { ScoringTuningCard } from "../../components/security/ScoringTuningCard";
import { useToast } from "../../contexts/ToastContext";
import { formatError, securityAPI } from "../../utils/api";

const extraPathsKey = ["security-extra-paths"];

// Settings > Security watchdog: extra config files every host with the
// configs check watches (each host can add its own on its Security tab),
// and the scoring and baseline tuning.
export default function SecuritySettings() {
	const toast = useToast();
	const queryClient = useQueryClient();
	const [saveError, setSaveError] = useState("");

	const { data, isLoading, error } = useQuery({
		queryKey: extraPathsKey,
		queryFn: () => securityAPI.getExtraPaths().then((res) => res.data),
	});
	const save = useMutation({
		mutationFn: (paths) => securityAPI.updateExtraPaths(paths),
		onMutate: () => setSaveError(""),
		onSuccess: (res) => {
			queryClient.setQueryData(extraPathsKey, res.data);
			toast.success("Watched paths saved. Agents pick them up shortly.");
		},
		onError: (err) => setSaveError(formatError(err)),
	});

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
					more on their Security tab.
				</p>
			</div>
			<div className="rounded-lg border border-secondary-200 bg-white p-4 dark:border-secondary-700 dark:bg-secondary-800">
				{isLoading ? (
					<p className="text-sm text-secondary-500">Loading…</p>
				) : error ? (
					<p className="text-sm text-red-700 dark:text-red-300">
						Could not load the watched paths: {formatError(error)}
					</p>
				) : (
					<ExtraPathsEditor
						paths={data?.paths ?? []}
						canEdit
						saving={save.isPending}
						serverError={saveError}
						onSave={(paths) => save.mutate(paths)}
						label="Extra files watched on every host"
					/>
				)}
			</div>
			<ScoringTuningCard />
		</div>
	);
}
