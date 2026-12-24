// The connect page's script. What the server checked is in the data-
// attributes of the element #connect.
//
// The button has the person touch their passkey and hands its answer to the
// node. The node answers with the way back to the assistant. For a person in
// more than one account it answers with the accounts first, and the page asks
// which one. Whatever a name holds, it is written as text.
import { accountName, failures, named, post, take, touchPasskey } from "./page.js";

const page = document.getElementById("connect");
const asked = page.dataset;
const actions = page.querySelector(".actions");
const approve = actions.querySelector("button");

Object.assign(failures, {
	invalid_ticket: ["That took too long. Please start again in ", named(asked.assistant), "."],
	no_account: "You are not in any account here.",
	not_in_account: "You are not in this account.",
});

// next has the node answer, and goes on from what it says. Nothing on the page
// can be used once the browser is on its way back to the assistant.
function next(request) {
	return take(
		async () => {
			const answer = await request();
			if (answer.redirectTo) {
				location.assign(answer.redirectTo);
			} else {
				askForAccount(answer);
			}
		},
		(failure) => actions.before(failure),
	);
}

// askForAccount puts the person's accounts in place of what the page said. None
// is picked for them, and "Approve" works once they have picked one.
function askForAccount({ ticket, person, accounts }) {
	const choices = document.createElement("fieldset");
	const question = document.createElement("legend");
	question.className = "ask";
	question.append("Signed in as ", named(person), ". Which account should ", named(asked.assistant), " work in?");
	choices.append(question);
	let picked = "";
	for (const { id, name, alike } of accounts) {
		const radio = document.createElement("input");
		radio.type = "radio";
		radio.name = "account";
		radio.addEventListener("change", () => {
			picked = id;
			approve.disabled = false;
		});
		const choice = document.createElement("label");
		choice.append(radio, accountName(name || id, alike && id));
		choices.append(choice);
	}
	page.replaceChildren(page.querySelector("h1"), choices, actions);
	approve.textContent = "Approve";
	approve.onclick = () => next(() => post("/authorize/approve", { ticket, accountId: picked }));
	choices.querySelector("input").focus();
}

approve.onclick = () =>
	next(() =>
		touchPasskey({
			clientId: asked.clientId,
			redirectUri: asked.callback,
			state: asked.state,
			codeChallenge: asked.codeChallenge,
			codeChallengeMethod: asked.codeChallengeMethod,
			resource: asked.resource,
		}),
	);
