import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useToast } from "../../contexts/ToastContext";
import { formatError, securityAPI } from "../../utils/api";
import { ExtraPathsEditor } from "./ExtraPathsEditor";
import { ScoringTuningCard } from "./ScoringTuningCard";

export const extraPathsKey = ["security-extra-paths"];

// GlobalSecuritySettings is the settings that apply to every host: extra
// config files the configs check watches, and the scoring and baseline
// tuning. Shown in Settings > Security watchdog and on the Security page.
// Needs can_manage_settings.
export function GlobalSecuritySettings() {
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
		<>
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
		</>
	);
}
