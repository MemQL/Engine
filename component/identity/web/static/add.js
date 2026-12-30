// What follows a letter of the connect page, in the browser that asked for it: the person adds
// a passkey, and goes back to the request that they had begun, which they approve with it. The
// letter itself approves nothing. So the only other way from here is back, without a passkey.
import { addPasskey, failures, named, readyPasskey, take } from "./page.js";

Object.assign(failures, {
	enrolment_expired: "That took too long. Go back, and ask for a new letter.",
	enrolment_already_used: "This letter was used already. Go back and use your new passkey, or ask for a new letter.",
	enrolment_revoked: "This letter was called off. Go back, and ask for a new one.",
	account_not_active: "You no longer have access here.",
	persist_failed: "Your new passkey could not be stored. Go back, and ask for a new letter.",
});

// After one of these the letter adds no passkey any more, and there is only the way back.
const ends = new Set(["enrolment_expired", "enrolment_already_used", "enrolment_revoked", "account_not_active", "persist_failed"]);

export function paragraph(className, ...parts) {
	const made = document.createElement("p");
	made.className = className;
	made.append(...parts);
	return made;
}

export function button(className, words, does) {
	const made = document.createElement("button");
	made.type = "button";
	made.className = className;
	made.textContent = words;
	made.onclick = does;
	return made;
}

export function choices(...buttons) {
	const made = document.createElement("div");
	made.className = "actions";
	made.append(...buttons);
	return made;
}

// typed is a field with its label. enter is the button that the key "Enter" stands for.
export function typed(className, words, field, enter) {
	const label = document.createElement("label");
	label.className = className;
	const input = document.createElement("input");
	Object.assign(input, field);
	input.onkeydown = ({ key }) => {
		if (key === "Enter") {
			enter.click();
		}
	};
	label.append(words, input);
	return label;
}

// show puts something else under the page's heading. Whoever uses the page without seeing it
// hears it.
export function show(page, news, ...more) {
	news.tabIndex = -1;
	page.replaceChildren(page.querySelector("h1"), news, ...more);
	news.focus();
}

// ended shows what somebody reads whose letter or code was good, and led to nothing. It cannot
// be tried again. The answer is whether that is what happened.
export function ended(page, code, answer) {
	if (code === "letter_spent") {
		show(page, paragraph("ask", "This letter is used up."),
			paragraph("", "Something went wrong, and nothing was approved. Go back, and ask for a new letter."),
			paragraph("reference", `Reference: ${answer.errorId}`),
			choices(backTo(answer.returnTo)));
		return true;
	}
	if (code === "access_changed") {
		show(page, paragraph("ask", "Your access changed while you followed this letter."),
			paragraph("", "Go back and start again."),
			choices(backTo(answer.returnTo)));
		return true;
	}
	return false;
}

function backTo(address) {
	return button("other", "Back to the sign-in page", () => location.assign(address));
}

// addAndGoBack goes on from the node's answer to a letter or to its code.
export async function addAndGoBack(page, { enrolmentCode, person, hasPasskey, assistant, returnTo }) {
	const back = backTo(returnTo);
	const news = paragraph("ask", named(assistant), " needs a passkey.");
	if (!window.PublicKeyCredential) {
		show(page, news, paragraph("", "This browser cannot make a passkey, so nothing was approved. Start again in another one."), choices(back));
		return;
	}
	const authorization = `Enrolment ${enrolmentCode}`;
	// What fails here is tried again at the press, which says why.
	await readyPasskey(authorization).catch(() => {});
	const add = button("", "Add a passkey", () =>
		take(
			async () => {
				await addPasskey(authorization);
				location.assign(returnTo);
			},
			(failure, code) => {
				if (ends.has(code)) {
					show(page, failure, choices(backTo(returnTo)));
				} else {
					actions.before(failure);
				}
			},
		),
	);
	const actions = choices(add, back);
	show(page, news,
		paragraph("", "Add one here for ", named(person), ". You then come back to where you began, and approve with it."),
		hasPasskey ? paragraph("", "You have a passkey already. If it is at hand, go back and use that one.") : "",
		paragraph("hint", "If this device cannot make a passkey, go back. Nothing is approved without one."),
		actions);
}
