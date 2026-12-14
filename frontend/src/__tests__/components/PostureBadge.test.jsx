import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import PostureBadge from "../../components/security/PostureBadge";
import {
	riskScoreText,
	SCORED_POSTURES,
	TONE_CLASSES,
} from "../../components/security/securityLabels";

describe("PostureBadge", () => {
	it("shows a dash when the watchdog is off", () => {
		render(<PostureBadge posture={null} riskScore={50} />);
		const dash = screen.getByTitle(
			"The security watchdog is off for this host",
		);
		expect(dash).toHaveTextContent("—");
		expect(screen.queryByText("50")).toBeNull();
	});

	it("shows the label and score for a scored status", () => {
		render(<PostureBadge posture="HIGH" riskScore={40} />);
		expect(screen.getByText("High risk")).toBeInTheDocument();
		expect(screen.getByTitle("Risk score 40 out of 100")).toHaveTextContent(
			"40",
		);
	});

	it("tells screen readers what the bare score means", () => {
		render(<PostureBadge posture="HIGH" riskScore={40} />);
		const score = screen.getByTitle("Risk score 40 out of 100");
		expect(score.textContent).toBe("Risk score 40 out of 100");
		const hidden = [...score.querySelectorAll(".sr-only")].map(
			(el) => el.textContent,
		);
		expect(hidden).toEqual(["Risk score ", " out of 100"]);
	});

	it("shows a score of zero", () => {
		render(<PostureBadge posture="HEALTHY" riskScore={0} />);
		expect(screen.getByTitle("Risk score 0 out of 100")).toHaveTextContent("0");
	});

	it("never shows a score for a status without one", () => {
		for (const posture of ["STALE", "LEARNING", "CALIBRATING", "WAITING"]) {
			const { unmount } = render(
				<PostureBadge posture={posture} riskScore={77} />,
			);
			expect(screen.queryByText("77")).toBeNull();
			unmount();
		}
		render(<PostureBadge posture="STALE" riskScore={77} />);
		expect(screen.getByText("No recent report")).toBeInTheDocument();
	});

	it("can leave the score out for tables with a score column", () => {
		render(<PostureBadge posture="HIGH" riskScore={40} showScore={false} />);
		expect(screen.getByText("High risk")).toBeInTheDocument();
		expect(screen.queryByText("40")).toBeNull();
	});

	it("falls back to the plain tone for a status it does not know", () => {
		render(<PostureBadge posture="SOMETHING_NEW" riskScore={10} />);
		const badge = screen.getByText("SOMETHING_NEW");
		for (const cls of TONE_CLASSES.muted.split(" ")) {
			expect(badge.className).toContain(cls);
		}
		expect(screen.queryByText("10")).toBeNull();
	});
});

describe("riskScoreText", () => {
	it("gives N / 100 only for scored statuses with a score", () => {
		expect(riskScoreText("CRITICAL", 91)).toBe("91 / 100");
		expect(riskScoreText("HEALTHY", 0)).toBe("0 / 100");
		expect(riskScoreText("HIGH", null)).toBeNull();
		expect(riskScoreText("HIGH", undefined)).toBeNull();
		expect(riskScoreText("STALE", 40)).toBeNull();
	});

	it("scores exactly the five risk bands", () => {
		expect(SCORED_POSTURES).toEqual([
			"HEALTHY",
			"LOW",
			"ELEVATED",
			"HIGH",
			"CRITICAL",
		]);
	});
});
