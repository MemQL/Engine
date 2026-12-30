// The script of the page that a letter of the connect page opens.
//
// What opens the letter stands behind the # of the address, which no browser sends to the node.
// It leaves the address at once and goes in the body of a request. In another browser than the
// one that asked for the letter it opens nothing, and gives a code to type there.
import { addAndGoBack, button, choices, paragraph, show } from "./add.js";
import { postHere, take } from "./page.js";

const page = document.getElementById("letter");
const waiting = [...page.children].slice(1);
const token = location.hash.replace(/^#signin=/, "");
history.replaceState(null, "", location.pathname);
// Whoever follows another letter in this tab changes the address alone.
window.addEventListener("hashchange", () => location.reload());

// What ends the page: what happened, and what the person can do.
const startAgain = "Go back to the app that you came from, and start again.";
const over = {
	letter_over: ["This link cannot be used any more.", "Each one works once, within ten minutes. " + startAgain],
	request_ended: ["This request has ended.", "Nothing was approved. " + startAgain],
	letter_elsewhere_only: ["You asked for this letter in another browser.", "Open its link there. Nothing was approved."],
	person_inactive: ["You no longer have access here.", ""],
};

// failed says what went wrong. again is there for what may go better at the next try.
function failed(failure, code, again) {
	if (over[code]) {
		const [happened, todo] = over[code];
		show(page, paragraph("ask", happened), paragraph("", todo));
	} else {
		show(page, failure, choices(button("", "Try again", again)));
	}
}

function open() {
	page.replaceChildren(page.querySelector("h1"), ...waiting);
	take(
		async () => addAndGoBack(page, await postHere("/authorize/letter/complete", { token })),
		(failure, code) => {
			if (code === "letter_elsewhere") {
				offerCode();
			} else {
				failed(failure, code, open);
			}
		},
	);
}

function offerCode() {
	const actions = choices(button("", "Generate code", () =>
		take(
			async () => showCode(await postHere("/authorize/letter/code", { token })),
			(failure, code) => (over[code] ? failed(failure, code) : actions.before(failure)),
		),
	));
	show(page, paragraph("ask", "You asked for this letter in another browser."),
		paragraph("", "Open its link there. Or generate a code here, and type it on the page where you asked."),
		paragraph("hint", "Do this only if you asked for the letter yourself. Give the code to nobody."),
		actions);
}

function showCode({ code, seconds }) {
	const minutes = Math.max(1, Math.floor(seconds / 60));
	show(page, paragraph("ask", "Type this code where you asked for the letter."),
		paragraph("code", code),
		paragraph("hint", minutes === 1 ? "It works once, for about a minute." : `It works once, for about ${minutes} minutes.`));
}

open();
