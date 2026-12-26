// The script of the page on which a person removes a passkey, and the owner of the instance
// one of somebody else's.
//
// The button has them touch one. The node answers with that person's passkeys, and with a
// ticket that removes any of them for the next minutes. The ticket stays in this page's
// memory. After each removal the page is drawn from what the node answers, so it shows
// what is left and not what should be left. People choose the names: whatever one holds, it
// is written as text.
import { failures, named, post, take, touchPasskey } from "./page.js";

const page = document.getElementById("passkeys");
const heading = page.querySelector("h1");
const [line, hint] = page.querySelectorAll("p");
const actions = page.querySelector(".actions");
const start = actions.querySelector("button");

Object.assign(failures, {
	invalid_ticket: "Please show your passkeys again.",
	last_way_in: "This is your only way in, so it was not removed. Add another passkey first, and then remove this one.",
	unknown_passkey: "This passkey is not there any more.",
	unknown_person: "Nobody here has this address.",
	instance_owner_required: "Only the owner of this instance can remove the passkey of somebody else.",
});

function paragraph(...parts) {
	const made = document.createElement("p");
	made.append(...parts);
	return made;
}

// when says what happened at a time, as the person's own browser writes times.
function when(what, time) {
	const at = document.createElement("time");
	at.dateTime = time;
	at.textContent = new Date(time).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
	const made = paragraph(`${what} `, at);
	made.className = "when";
	return made;
}

// place puts the reason of a failure where the person is. A ticket that is over leads back to
// the start.
const place = (where) => (failure, code) => {
	if (code !== "invalid_ticket") {
		where.append(failure);
		return;
	}
	page.replaceChildren(heading, line, hint, failure, actions);
	start.disabled = false;
	start.focus();
};

// show puts passkeys in place of what the page said: the person's own, or of whoever has the
// address that the owner of the instance asked for. news is what just happened to one.
//
// AN ANSWER WITHOUT A LIST IS NOT AN EMPTY LIST. The node that answers may be of another
// release than this page, and its answer may have neither the list nor the ticket. An empty
// list would say that no passkey lets anybody in.
function show(ticket, { passkeys, anybodysPasskeys }, address = "", news = "") {
	if (!ticket || !passkeys) {
		throw new Error("the answer has no list of passkeys");
	}
	const whose = address ? paragraph("Passkeys of ", named(address)) : line;
	whose.className = "ask";
	const list = document.createElement("ul");
	list.setAttribute("role", "list"); // which a list drawn without its marks may lose
	list.append(...passkeys.map((passkey) => row(ticket, address, passkey)));
	page.replaceChildren(heading, whose, news, passkeys.length ? list : paragraph("There is none."), anybodysPasskeys ? finding(ticket, address) : "");
	// Whoever uses the page without seeing it, or without a pointer, goes on from
	// here. It is no button, so a key that is still down removes nothing more.
	const from = news || whose;
	from.tabIndex = -1;
	from.focus();
}

// row is one passkey and the button that removes it.
function row(ticket, address, { id, label, person, since, lastUsed, touched }) {
	const which = paragraph(named(label));
	which.className = "who";
	which.id = `which-${id}`;
	const added = when("Added", since);
	added.id = `since-${id}`;
	const remove = document.createElement("button");
	remove.type = "button";
	remove.id = `remove-${id}`;
	remove.textContent = "Remove";
	// Which of the buttons called Remove this is, for whoever hears its name alone.
	remove.setAttribute("aria-labelledby", `${remove.id} ${which.id} ${added.id}`);
	const row = document.createElement("li");
	row.append(which, person ? paragraph(named(person)) : "", added, lastUsed ? when("Last used", lastUsed) : "",
		touched ? paragraph("You used this one just now.") : "", remove);

	remove.onclick = () =>
		take(async () => {
			// The next one moves up to where this one was. The step takes half a second at
			// least, so that the second click of two cannot remove that as well.
			const [answer] = await Promise.all([
				post("/passkeys/remove", { ticket, address, passkeyId: id }),
				new Promise((done) => setTimeout(done, 500)),
			]);
			const ended = answer.everySignInEnded ? "Every sign-in has ended, and what was connected with this passkey." : "Only what was signed in or connected with another passkey goes on.";
			show(ticket, answer, address, paragraph("Removed ", named(label), `. ${ended} The device may still offer it: delete it there too.`));
		}, place(row));
	return row;
}

// finding asks the owner of the instance whose passkeys to show. With no address they are
// their own.
function finding(ticket, address) {
	const field = document.createElement("label");
	const whose = document.createElement("input");
	whose.type = "email";
	whose.autocomplete = "off";
	whose.value = address;
	field.className = "field";
	field.append("Somebody else's, by their email address", whose);
	const find = document.createElement("button");
	find.type = "button";
	find.className = "other";
	find.textContent = "Show";
	const both = document.createElement("div");
	both.className = "actions";
	both.append(field, find);
	find.onclick = () =>
		take(async () => {
			const asked = whose.value.trim();
			show(ticket, await post("/passkeys/find", { ticket, address: asked }), asked);
		}, place(both));
	whose.onkeydown = ({ key }) => {
		if (key === "Enter") {
			find.click();
		}
	};
	return both;
}

start.onclick = () =>
	take(
		async () => {
			const answer = await touchPasskey({ purpose: "passkeys" });
			show(answer.ticket, answer);
		},
		(failure) => actions.before(failure),
	);
