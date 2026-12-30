// The script of the page on which a person ends what their assistants hold.
//
// The button has them touch their passkey. The node answers with that person's
// connections, and with a ticket that ends any of them for the next minutes. The
// ticket stays in this page's memory. After each ending the page is drawn from
// what the node answers, so it shows what is left and not what should be left.
// Other people chose the names of the accounts: whatever a name holds, it is
// written as text.
import { accountName, failures, named, post, take, touchPasskey } from "./page.js";

const page = document.getElementById("connections");
const heading = page.querySelector("h1");
const line = page.querySelector(".ask");
const actions = page.querySelector(".actions");
const start = actions.querySelector("button");

Object.assign(failures, {
	invalid_ticket: "That took too long. Please show your connections again.",
});

function paragraph(...parts) {
	const made = document.createElement("p");
	made.append(...parts);
	return made;
}

// shown is a time as the person's own browser writes times.
const shown = (time) => new Date(time).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

// when says what happened at a time.
function when(what, time) {
	const at = document.createElement("time");
	at.dateTime = time;
	at.textContent = shown(time);
	const made = paragraph(`${what} `, at);
	made.className = "when";
	return made;
}

// show puts the person's connections in place of what the page said. news is what
// just happened to one.
//
// AN ANSWER WITHOUT A LIST IS NOT AN EMPTY LIST. The node that answers may be of
// another release than this page, and its answer may have neither the list nor the
// ticket. An empty list would say that nothing can act for the person.
function show(ticket, connections, news = "") {
	if (!ticket || !connections) {
		throw new Error("the answer has no list of connections");
	}
	const list = document.createElement("ul");
	list.setAttribute("role", "list"); // which a list drawn without its marks may lose
	list.append(...connections.map((connection) => row(ticket, connection)));
	page.replaceChildren(heading, line, news, connections.length ? list : paragraph("No agent provider is connected."));
	// Whoever uses the page without seeing it, or without a pointer, goes on from
	// here. It is no button, so a key that is still down ends nothing more.
	const from = news || line;
	from.tabIndex = -1;
	from.focus();
}

// row is one connection and the button that ends it.
function row(ticket, { id, assistant, account, accountId, door, since, lastUsed }) {
	const who = paragraph(named(assistant), " in ", accountName(account, accountId));
	who.className = "who";
	who.id = `who-${id}`;
	const connected = when("Connected", since);
	connected.id = `since-${id}`;
	const end = document.createElement("button");
	end.type = "button";
	end.id = `end-${id}`;
	end.textContent = "End";
	// Which of the buttons called End this is, for whoever hears its name alone.
	end.setAttribute("aria-labelledby", `${end.id} ${who.id} ${connected.id}`);
	// A new connection was last used when it was made, and one time is not said twice.
	const used = shown(lastUsed) === shown(since) ? "" : when("Last used", lastUsed);
	const row = document.createElement("li");
	row.append(who, paragraph(door), connected, used, end);

	end.onclick = () =>
		take(
			async () => {
				// The next connection moves up to where this one was. The step takes half a
				// second at least, so that the second click of two cannot end that as well.
				const [answer] = await Promise.all([
					post("/connections/end", { ticket, sessionId: id }),
					new Promise((done) => setTimeout(done, 500)),
				]);
				const news = paragraph("Ended the connection of ", named(assistant), " in ", accountName(account, accountId), ".");
				show(ticket, answer.connections, news);
			},
			(failure, code) => {
				if (code !== "invalid_ticket") {
					row.append(failure);
					return;
				}
				page.replaceChildren(heading, line, failure, actions);
				start.disabled = false;
				start.focus();
			},
		);
	return row;
}

start.onclick = () =>
	take(
		async () => {
			const { ticket, connections } = await touchPasskey({ purpose: "connections" });
			show(ticket, connections);
		},
		(failure) => actions.before(failure),
	);
