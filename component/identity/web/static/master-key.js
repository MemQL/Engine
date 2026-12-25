// The script of the page on which an owner replaces the instance's master key.
//
// The button has them touch their passkey. The node answers with where that
// stands, and with a ticket. For the next minutes the ticket can start it, and for
// an hour it can ask how it goes, so that somebody can watch it end. It stays in
// this page's memory. While the work goes on the page asks every five seconds.
//
// WHAT HAS NOT CHANGED IS LEFT ALONE: whatever is put on the page is read out to
// whoever does not see it. How many values are done changes all the time, so that
// has a place of its own, where nothing is read out.
//
// Other people chose the names of the nodes, the tables and the records: whatever a
// name holds, it is written as text.
import { failures, named, paragraph, post, take, touchPasskey, when } from "./page.js";

const page = document.getElementById("master-key");
const heading = page.querySelector("h1");
const line = page.querySelector(".ask");
const actions = page.querySelector(".actions");
const first = actions.querySelector("button");

Object.assign(failures, {
	no_second_key: "Nothing has begun. The sign-in node holds one key, and every node needs both.",
});

// said is what the page says of where it stands, progress how far the work is,
// toReplace what stood under the old key, and news what belongs beside the buttons:
// what came of a press, and what is in the way of the next.
const said = document.createElement("div");
const progress = document.createElement("div");
const toReplace = document.createElement("div");
const news = document.createElement("div");
for (const place of [said, toReplace, news]) {
	place.setAttribute("aria-live", "polite");
}

const fiveSeconds = 5 * 1000;
const anHour = 60 * 60 * 1000;
let ticket = "";
let asking = 0; // the timer until the page asks again
let over = 0; // the timer until the ticket is of no more use

// What the Engine calls its own nodes. An app chose the name of any other kind.
const kindsOfNode = new Map([
	["identity", "sign-in node"],
	["bff", "API node"],
]);

const holdsBoth = ({ seals, opens, says }, { from, to }) => says && seals === to && opens === from;

// marked is the mark of a key. Whoever reads it compares it with the one that the
// deployment's command prints.
function marked(mark) {
	const made = document.createElement("code");
	made.textContent = mark;
	return made;
}

// keysOf is what a node says of the keys it holds, as the parts of a sentence.
function keysOf(node, is) {
	const { seals, opens, says } = node;
	if (!says) {
		return ["does not say which keys it holds. If it has stopped, this ends by itself within 30 minutes."];
	}
	if (holdsBoth(node, is)) {
		return ["holds both keys."];
	}
	const [one, another] = new Set([seals, opens].filter(Boolean));
	if (!one) {
		return ["holds no key."];
	}
	if (!another) {
		return ["holds one key, ", marked(one), "."];
	}
	return [seals === is.from && opens === is.to ? "holds both keys, the other way round." : "holds two keys, but not these two."];
}

function aboutNode(node, says) {
	const { id, type } = node;
	return [named(id), " (", kindsOfNode.get(type) ?? named(type), ") ", ...says];
}

const listOfNodes = (nodes, is) => list(nodes.map((node) => aboutNode(node, keysOf(node, is))));

// aboutHolder is what still needs the old key. The end waits for a node a while
// longer than it is there, or has the wrong keys.
function aboutHolder(name, is) {
	const node = is.nodes.find(({ id }) => id === name);
	if (node) {
		return aboutNode(node, holdsBoth(node, is) ? ["holds both keys by now. This ends by itself."] : keysOf(node, is));
	}
	if (is.gone?.includes(name)) {
		return [named(name), " is gone by now. If it stays away, this ends by itself."];
	}
	return [named(name), " (a table or a view)"];
}

// kindOf is a kind of record in words, and a table by its own name.
function kindOf(kind) {
	if (!kind.includes(":")) {
		return named(kind);
	}
	const words = kind.split(":").pop().replaceAll(/([a-z])([A-Z])/g, "$1 $2");
	return named(words.toLowerCase());
}

function list(rows) {
	const made = document.createElement("ul");
	made.className = "names";
	made.setAttribute("role", "list"); // which a list drawn without its marks may lose
	for (const parts of rows) {
		const row = document.createElement("li");
		row.append(...parts);
		made.append(row);
	}
	return made;
}

// underTheOldKey is what to change elsewhere, when somebody else had the key. A
// credential can be replaced where it comes from. All else is only counted.
//
// IT STAYS when the old key is gone, and while somebody looks again: to replace each of
// these takes longer. With another key the node tells of that one, so the page says that
// the list ends then. Before the first end it is not whole, and nobody is shown a part
// of it.
function underTheOldKey({ finishedAt, sealedAgain, credentials = [], counted = [] }) {
	if (!finishedAt || !(sealedAgain > 0)) {
		return [];
	}
	const parts = [when("The last replacement finished", finishedAt)];
	if (credentials.length || counted.length) {
		const title = document.createElement("h2");
		title.textContent = "If the old key may have been stolen";
		parts.push(title);
	}
	if (credentials.length) {
		parts.push(
			paragraph("Replace each of these where it comes from. Finish the list before you add another key: it is gone after that."),
			list(credentials.map(({ name, kind }) => [named(name), " (", kindOf(kind), ")"])),
		);
	}
	if (counted.length) {
		parts.push(
			paragraph(credentials.length ? "Sealed with the old key as well, by number:" : "Sealed with the old key, by number:"),
			list(counted.map(({ kind, records }) => [kindOf(kind), `: ${records.toLocaleString()}`])),
		);
	}
	return parts;
}

// linesOf is what the page says of a state. What a person does next is always first,
// in the node's own words.
//
// AN END THAT SEALED NOTHING IS NO SUCCESS. The second key can be the new one then,
// and to take it away would leave the instance with the old one. The node's sentence
// says what to do, and the page adds nothing to it.
function linesOf(is) {
	const lines = [paragraph(is.next)];
	if (is.quietSince) {
		lines.push(when("The work last made progress", is.quietSince));
	}
	if (is.state === "one_key" || is.state === "not_ready") {
		lines.push(listOfNodes(is.nodes, is));
	}
	if (is.state === "ready") {
		lines.push(paragraph("The key ", marked(is.from), " goes, and ", marked(is.to), " takes its place."));
	}
	if (is.state === "held") {
		lines.push(list((is.heldBy ?? []).map((name) => aboutHolder(name, is))));
	}
	return lines;
}

// progressOf is how far it is. The number is of every look between the two keys, so
// while somebody looks again it begins with what was sealed before.
function progressOf({ state, sealedAgain, startedAt, finishedAt }) {
	if (state !== "running") {
		return [];
	}
	return [
		paragraph(`${sealedAgain.toLocaleString()} ${sealedAgain === 1 ? "value" : "values"} sealed again ${finishedAt ? "in all" : "so far"}.`),
		when("It began", startedAt),
	];
}

// newsOf is why a start has begun nothing, and why nobody can look again. Where it
// stands does not say so: it can be done, which reads as if there were nothing to do.
function newsOf(is, nothingBegan) {
	if (nothingBegan && (is.state === "running" || is.state === "held")) {
		return [paragraph("It had begun already.")];
	}
	if (nothingBegan?.waitsFor?.length) {
		return [
			paragraph("Nothing has begun: every node has to hold both keys first, in the same order. These are in the way:"),
			listOfNodes(nothingBegan.waitsFor, is),
		];
	}
	if (nothingBegan) {
		return [paragraph("Nothing has begun.")];
	}
	if (is.state === "done" && is.heldBy?.length) {
		return [
			paragraph("To look again after a backup was brought back, every node has to hold the old key too. These do not:"),
			listOfNodes(is.nodes.filter(({ id }) => is.heldBy.includes(id)), is),
		];
	}
	return [];
}

const isList = (part) => part?.tagName === "UL";

// renew has a place hold these parts, and leaves alone each one that reads as it
// did. A list is renewed line by line.
function renew(place, parts) {
	for (const was of [...place.children]) {
		if (!parts.some((part) => part.isEqualNode(was) || (isList(part) && isList(was)))) {
			was.remove();
		}
	}
	for (const [n, part] of parts.entries()) {
		const there = place.children[n];
		if (isList(part) && isList(there)) {
			renew(there, [...part.children]);
		} else if (!there?.isEqualNode(part)) {
			place.insertBefore(part, there ?? null);
		}
	}
	while (place.children.length > parts.length) {
		place.lastElementChild.remove();
	}
}

// show puts where it stands in place of what the page said, and asks again as long
// as the work goes on.
//
// AN ANSWER THAT DOES NOT SAY WHERE IT STANDS IS NO STATE. A node of another release
// can answer the touch with something else.
function show({ masterKey: is, nothingBegan }) {
	if (!is?.state) {
		throw new Error("the answer does not say where it stands");
	}
	renew(said, linesOf(is));
	renew(progress, progressOf(is));
	renew(toReplace, underTheOldKey(is));
	renew(news, newsOf(is, nothingBegan));
	actions.replaceChildren(...buttonsOf(is));
	if (!said.isConnected) {
		page.replaceChildren(heading, line, said, progress, toReplace, news, actions);
	}
	clearTimeout(asking);
	if (is.state === "running" || is.state === "held") {
		asking = setTimeout(ask, fiveSeconds);
	}
}

// ask asks where it stands. That it could not is said once, however often it could
// not, and the page goes on asking.
async function ask() {
	try {
		const answer = await post("/master-key/state", { ticket });
		if (ticket) {
			show(answer);
		}
	} catch (error) {
		if (isRefused(error.code)) {
			touchAgain();
		} else if (ticket) {
			renew(news, [paragraph("This page could not ask where it stands. It goes on asking.")]);
			asking = setTimeout(ask, fiveSeconds);
		}
	}
}

// The ticket is of no more use when its time is over, and when its person is no owner
// any more.
const isRefused = (code) => code === "invalid_ticket" || code === "assertion_rejected";

// touchAgain keeps what the page shows, and has the first button on it again.
function touchAgain() {
	clearTimeout(asking);
	clearTimeout(over);
	ticket = "";
	const isHere = actions.contains(document.activeElement);
	renew(news, [paragraph("Touch your passkey to see where it stands now.")]);
	first.disabled = false;
	actions.replaceChildren(first);
	if (isHere) {
		first.focus();
	}
}

// buttonsOf is what can be begun. Nobody is asked to look again while a node holds one
// key: nothing would begin then.
function buttonsOf(is) {
	const why = document.createElement("small");
	if (is.state === "ready") {
		why.textContent = "The old key stays on the instance until nothing needs it any more. You can close this page while the work goes on.";
		return [startButton("Replace the key"), why];
	}
	if (is.state === "done" && !is.heldBy?.length) {
		// Rows of a backup that come back after the end change nothing of the state.
		why.textContent = "For when a backup was brought back after the work had ended. What came with it can still need the old key.";
		const again = startButton("Look again");
		again.className = "button";
		return [again, why];
	}
	return [];
}

function startButton(words) {
	const button = document.createElement("button");
	button.type = "button";
	button.textContent = words;
	button.onclick = () =>
		take(
			async () => {
				const answer = await post("/master-key/start", { ticket });
				show(answer);
				goOnFrom(answer.nothingBegan ? news : line);
			},
			(failure, code) => {
				if (isRefused(code)) {
					touchAgain();
					return;
				}
				actions.before(failure);
				// The sign-in node held two keys when it said what stands above.
				if (code === "no_second_key") {
					ask().then(() => goOnFrom(failure));
				}
			},
		);
	return button;
}

// Whoever uses the page without seeing it, or without a pointer, goes on from its
// first line, or from why nothing has begun, which also brings that into view. Neither
// is a button, so a key that is still down starts nothing.
function goOnFrom(place) {
	place.tabIndex = -1;
	place.focus();
}

first.onclick = () =>
	take(
		async () => {
			const answer = await touchPasskey({ purpose: "master-key" });
			show(answer);
			ticket = answer.ticket;
			clearTimeout(over);
			over = setTimeout(touchAgain, anHour);
			goOnFrom(line);
		},
		(failure) => actions.before(failure),
	);
