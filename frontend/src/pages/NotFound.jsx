import { ArrowLeft, FileQuestion } from "lucide-react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";

/** Shown for any address the app has no page for. */
const NotFound = () => {
	const location = useLocation();
	const navigate = useNavigate();

	return (
		<div className="flex items-center justify-center h-64">
			<div className="text-center">
				<FileQuestion
					className="mx-auto mb-3 h-10 w-10 text-secondary-400"
					aria-hidden="true"
				/>
				<h2 className="text-xl font-semibold text-secondary-900 dark:text-white mb-2">
					Page not found
				</h2>
				<p className="text-secondary-600 dark:text-secondary-300">
					There is no page at{" "}
					<code className="font-mono break-all">{location.pathname}</code>.
				</p>
				<div className="mt-4 flex items-center justify-center gap-2">
					<button
						type="button"
						className="btn-outline inline-flex items-center gap-1 text-sm"
						onClick={() => navigate(-1)}
					>
						<ArrowLeft className="h-4 w-4" />
						Back
					</button>
					<Link to="/" className="btn-primary text-sm">
						Go to the dashboard
					</Link>
				</div>
			</div>
		</div>
	);
};

/**
 * /alerts (the address the mobile apps and older links use) lives under
 * Reporting. Keeps any filters in the query string.
 */
export const AlertsRedirect = () => {
	const { search } = useLocation();
	const params = new URLSearchParams({ tab: "alerts" });
	for (const [k, v] of new URLSearchParams(search)) {
		if (k !== "tab") params.append(k, v);
	}
	return <Navigate replace to={`/reporting?${params.toString()}`} />;
};

export default NotFound;
