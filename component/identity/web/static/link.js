// The link that an approved change may leave for the person who approved it, such as the
// one of an invitation. Whoever has it can use it, so the assistant that asked for the
// change never gets it. It comes here, to the tab in which the passkey was touched.
import { named, post } from "./page.js";

// What reads the link is kept in sessionStorage as well, which is this tab's alone, outlives
// a page that the browser dropped, and ends with the tab. A browser may be set to keep
// nothing: then the link comes only while the page stays.
const kept = (request) => `link-key-${request}`;

function keep(request, key) {
	try {
		sessionStorage.setItem(kept(request), key);
	} catch {
		// It is in this page for now.
	}
}

function find(request) {
	try {
		return sessionStorage.getItem(kept(request));
	} catch {
		return null;
	}
}

function forget(request) {
	try {
		sessionStorage.removeItem(kept(request));
	} catch {
		// Then nothing was kept.
	}
}

function paragraph(className, ...parts) {
	const made = document.createElement("p");
	made.className = className;
	made.append(...parts);
	return made;
}

// show puts the link in place of what the page said. It is text in a field and nothing to
// follow: it is for somebody else.
function show(page, { url, for: whom, until }) {
	const over = new Date(until).toLocaleString(undefined, { dateStyle: "full", timeStyle: "short" });
	const says = paragraph("ask", "Send this to ", named(whom), ". It works until ", over, ".");
	says.tabIndex = -1;
	const field = document.createElement("input");
	field.className = "link";
	field.readOnly = true;
	field.value = url;
	field.setAttribute("aria-label", "Link");
	const copy = document.createElement("button");
	copy.type = "button";
	copy.textContent = "Copy";
	copy.onclick = async () => {
		field.select();
		try {
			await navigator.clipboard.writeText(url);
			copy.textContent = "Copied";
		} catch {
			copy.textContent = "The link is selected. Please copy it.";
			field.focus();
		}
	};
	page.replaceChildren(page.querySelector("h1"), says, paragraph("", field),
		paragraph("hint", "Whoever has this link can use it. It is shown here once, so copy it before you close this page."),
		paragraph("actions", copy));
	says.focus();
}

// awaitLink asks the node for the link until it is there or the request's time is over. key
// is what the node gave this page with the approval, or was kept when it is another page.
// The change is made when the page in the assistant asks for it, which may take a while.
// Most changes leave no link, and then the page says at the end what it said before.
export async function awaitLink(page, request, key = find(request)) {
	if (!key) {
		return;
	}
	keep(request, key);
	const hint = paragraph("hint", "If there is a link for you to pass on, it appears here. Keep this page open.");
	page.append(hint);
	// Whoever comes back to this tab does not wait for the next turn.
	let goOn;
	document.addEventListener("visibilitychange", () => goOn?.());
	const over = Date.now() + 14 * 60_000;
	let link;
	let ended = false;
	for (let turn = 0; !link && !ended && Date.now() < over; turn++) {
		if (turn > 0) {
			await new Promise((done) => {
				goOn = done;
				setTimeout(done, turn < 15 ? 2_000 : 5_000);
			});
		}
		try {
			({ link } = await post("/approve/link", { request, key }));
		} catch (error) {
			// Whatever else went wrong may be better at the next turn.
			ended = error.code === "approval_ended";
		}
	}
	forget(request);
	hint.remove();
	if (link) {
		show(page, link);
	}
}
