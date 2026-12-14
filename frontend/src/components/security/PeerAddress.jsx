import { redactedPeer } from "./securityLabels";
import { Badge } from "./ui";

// PeerAddress shows a remote address and port. A redacted one shows its
// network and a badge; the hash is never shown.
export function PeerAddress({ raddr, rport }) {
	const port = rport !== undefined && rport !== null ? rport : null;
	const net = redactedPeer(raddr);
	if (net !== null) {
		return (
			<>
				{net || "unknown network"}
				{port !== null ? ` port ${port}` : ""}
				<span className="ml-2 font-sans">
					<Badge
						tone="muted"
						title="Kept as its network and a hash (Settings > Security)"
					>
						redacted
					</Badge>
				</span>
			</>
		);
	}
	const host = String(raddr ?? "").includes(":")
		? `[${raddr}]`
		: (raddr ?? "?");
	return (
		<>
			{host}
			{port !== null ? `:${port}` : ""}
		</>
	);
}
