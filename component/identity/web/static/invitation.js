// The script of the page that the link of an invitation opens.
//
// The node drew who invites whom before this runs. "Accept" lets the person in and gives
// this page a code that adds their first passkey, for a quarter of an hour. Until they have
// one the link goes on: accepting again, here or on the page opened anew, gives another
// code and ends the one before it. The passkey is what they sign in with from then on: this page signs nobody in.
import { addPasskey, failures, named, post, take } from "./page.js";

const page = document.getElementById("invitation");
const { code } = page.dataset;
const heading = page.querySelector("h1");
const actions = page.querySelector(".actions");
const signIn = document.getElementById("sign-in");
const over = document.getElementById("over");

const tooLong = "That took too long. Please try again.";
Object.assign(failures, {
	enrolment_expired: tooLong,
	enrolment_revoked: "Somebody went on with this link somewhere else. Please try again.",
	enrolment_invalid: tooLong,
	account_not_active: "You no longer have access here.",
});

// What ends the page, by the node's code for it.
const ends = {
	invitation_over: () => show(over),
	enrolment_already_used: () =>
		added("A passkey was added with this link already.", paragraph("hint", "If it is not yours, tell whoever invited you.")),
};

function paragraph(className, ...parts) {
	const made = document.createElement("p");
	made.className = className;
	made.append(...parts);
	return made;
}

// show puts something else in place of what the page said. Whoever uses the page without
// seeing it hears it.
function show(news, ...more) {
	news.hidden = false;
	news.tabIndex = -1;
	page.replaceChildren(heading, news, ...more);
	news.focus();
}

// added is the end of the page: where the person signs in with their passkey.
function added(says, ...more) {
	signIn.hidden = false;
	show(paragraph("ask", says), signIn, ...more);
}

// What the node gave this page when it let the person in: the code of an enrolment, and
// their address.
let accepted;

// step does one of the two steps. Where it fails, the reason is above the buttons, unless
// there is nothing more to do here.
function step(buttons, does) {
	return take(does, (failure, refusal) => {
		if (refusal?.startsWith("enrolment_")) {
			accepted = null; // the next press asks for another one
		}
		const end = ends[refusal] ?? (() => buttons.before(failure));
		end();
	});
}

// askForPasskey is the second step, which needs a press of its own: a browser makes a
// passkey only right after one.
function askForPasskey() {
	const add = document.createElement("button");
	add.type = "button";
	add.textContent = "Add a passkey";
	const buttons = paragraph("actions", add);
	add.onclick = () =>
		step(buttons, async () => {
			accepted ??= await post("/invitation/accept", { code });
			await addPasskey(`Enrolment ${accepted.enrolmentCode}`);
			history.replaceState({ added: true }, "", location.pathname);
			added("Your passkey is added.");
		});
	show(paragraph("ask", "You accepted the invitation."),
		paragraph("", "Now add a passkey for ", named(accepted.email), ". It is how you sign in from now on."),
		paragraph("hint", "If you close this page before that, open the link again."),
		buttons);
}

// That the passkey is added stays with this page in the history of the tab. Its code is over
// then, and whoever loads it anew would read only that. Another link that is opened in the same
// tab is another page.
if (!code) {
	if (history.state?.added) {
		added("Your passkey is added.");
	}
} else if (!window.PublicKeyCredential) {
	actions.replaceWith(paragraph("", "This browser cannot make a passkey. Open this link in another one."));
} else {
	const until = page.querySelector("time");
	until.textContent = new Date(until.dateTime).toLocaleString(undefined, { dateStyle: "full", timeStyle: "short" });
	actions.querySelector("button").onclick = () =>
		step(actions, async () => {
			accepted = await post("/invitation/accept", { code });
			askForPasskey();
		});
}
