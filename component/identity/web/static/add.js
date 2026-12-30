// What follows a letter of the connect page, in the browser that asked for it: the person adds
// a passkey, and goes back to the request that they had begun, which they approve with it. The
// letter itself approves nothing. So the only other way from here is back, without a passkey.
import { addPasskey, failures, named, take } from "./page.js";

Object.assign(failures, {
	enrolment_expired: "That took too long. Go back, and ask for a new letter.",
	enrolment_already_used: "A passkey was added with this letter already. Go back, and approve with it.",
	enrolment_revoked: "This letter was called off. Go back, and ask for a new one.",
	account_not_active: "You no longer have access here.",
	persist_failed: "Your new passkey could not be stored. Please try again.",
});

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

// addAndGoBack goes on from the node's answer to a letter or to its code.
export function addAndGoBack(page, { enrolmentCode, person, hasPasskey, assistant, returnTo }) {
	const goBack = () => location.assign(returnTo);
	const back = button("other", "Back to the sign-in page", goBack);
	const news = paragraph("ask", named(assistant), " needs a passkey.");
	if (!window.PublicKeyCredential) {
		show(page, news, paragraph("", "This browser cannot make a passkey, so nothing was approved. Start again in another one."), choices(back));
		return;
	}
	const add = button("", "Add a passkey", () =>
		take(
			async () => {
				await addPasskey(`Enrolment ${enrolmentCode}`);
				goBack();
			},
			(failure) => actions.before(failure),
		),
	);
	const actions = choices(add, back);
	show(page, news,
		paragraph("", "Add one here for ", named(person), ". You then come back to where you began, and approve with it."),
		hasPasskey ? paragraph("", "You have a passkey already. If it is at hand, go back and use that one.") : "",
		paragraph("hint", "If this device cannot make a passkey, go back. Nothing is approved without one."),
		actions);
}
