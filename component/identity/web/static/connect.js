// The connect page's script. What the server checked is in the data-
// attributes of the element #connect.
//
// The button has the person touch their passkey and hands its answer to the
// node. The node answers with the way back to the assistant. For a person in
// more than one account it answers with the accounts first, and the page asks
// which one. Whatever a name holds, it is written as text.
import { addAndGoBack, button, choices, ended, paragraph, show, typed } from "./add.js";
import { accountName, failures, named, post, postHere, take, Told, touchPasskey } from "./page.js";

const page = document.getElementById("connect");
const asked = page.dataset;
const actions = page.querySelector(".actions");
const approve = actions.querySelector("button");
const byEmail = document.getElementById("by-email"); // only where letters go out

Object.assign(failures, {
	invalid_ticket: ["That took too long. Please start again in ", named(asked.assistant), "."],
	no_account: "You are not in any account here.",
	not_in_account: "You are not in this account.",
	request_blocked: "No letter can be sent to this address now. Please check it, or try again later.",
	letters_busy: "No letter can be sent now. Please try again in a moment.",
	code_wrong: "That code does not work here. After five wrong tries, open the letter's link in this browser instead.",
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
	const list = document.createElement("fieldset");
	const question = document.createElement("legend");
	question.className = "ask";
	question.append("Signed in as ", named(person), ". Which account should ", named(asked.assistant), " work in?");
	list.append(question);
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
		list.append(choice);
	}
	byEmail?.remove();
	page.replaceChildren(page.querySelector("h1"), list, actions);
	approve.textContent = "Approve";
	approve.onclick = () => next(() => post("/authorize/approve", { ticket, accountId: picked }));
	list.querySelector("input").focus();
}

// request is what the page was drawn for.
const request = {
	clientId: asked.clientId,
	redirectUri: asked.callback,
	state: asked.state,
	codeChallenge: asked.codeChallenge,
	codeChallengeMethod: asked.codeChallengeMethod,
	resource: asked.resource,
};

approve.onclick = () =>
	next(() => touchPasskey(request, byEmail ? "No passkey was used. Please try again. If you have none here yet, choose \"Sign in by email\"." : undefined));

// askForLetter puts the way of somebody without a passkey in place of what the page said, and
// "Back" what it said before. A letter leads to a new passkey, and to nothing without one.
function askForLetter() {
	const before = [...page.childNodes];
	const goBack = () => {
		page.replaceChildren(...before);
		byEmail.focus();
	};
	const send = button("", "Send the letter", () => {
		if (!field.reportValidity()) {
			return; // the browser says what is missing
		}
		take(
			async () => {
				const { letter, codes } = await postHere("/authorize/letter/request", { ...request, email: field.value });
				awaitLetter(letter, codes, goBack);
			},
			(failure) => address.before(failure),
		);
	});
	const address = typed("field", "Email address", { type: "email", name: "email", autocomplete: "email", required: true }, send);
	const field = address.querySelector("input");
	show(page, paragraph("ask", "Sign in by email"),
		paragraph("", named(asked.assistant), " needs a passkey. If you have none at hand, we send you a letter with which you add one here. Then you approve with it."),
		address, choices(send, button("other", "Back", goBack)));
	field.focus();
}

// awaitLetter says the same whatever the address was. The page cannot know whether a letter
// went out, and must not seem to.
function awaitLetter(letter, codes, goBack) {
	// The answer is awaited: it drops the letter's cookie, and must not drop that of the next
	// letter. After five seconds it is given up. The letter then ends by itself, within its ten
	// minutes.
	const callOff = button("other", "Back", () =>
		take(async () => {
			try {
				await postHere("/authorize/letter/cancel", { letter }, AbortSignal.timeout(5000));
			} catch {
				// Nothing is left to do about it here.
			}
			goBack();
		}),
	);
	const news = paragraph("ask", "Look at your email.");
	const says = paragraph("", "If this address can sign in here, a letter is on its way. Open its link in this browser within ten minutes.");
	if (!codes) {
		show(page, news, says, choices(callOff));
		return;
	}
	const goOn = button("", "Continue", () =>
		take(
			async () => {
				if (digits.value.length !== 8) {
					throw new Told("Type the eight digits first.");
				}
				await addAndGoBack(page, await postHere("/authorize/letter/redeem", { code: digits.value }));
			},
			(failure, code, answer) => {
				if (!ended(page, code, answer)) {
					entry.before(failure);
				}
			},
		),
	);
	const entry = typed("digits", "Code", { type: "text", name: "code", inputMode: "numeric", autocomplete: "off" }, goOn);
	const digits = entry.querySelector("input");
	digits.oninput = () => {
		digits.value = digits.value.replace(/\D/g, "").slice(0, 8);
	};
	show(page, news, says,
		paragraph("hint", "Did it open in another browser? Choose \"Generate code\" there, and type the code here."),
		entry, choices(goOn, callOff));
}

if (byEmail) {
	byEmail.onclick = askForLetter;
}
