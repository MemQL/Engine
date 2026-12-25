// The script of the page on which a person approves or declines what an app asks.
//
// The node drew what is asked before this runs, and holds it. "Approve" has the
// person touch their passkey for this request, and "Decline" takes no passkey. The
// request's id is in the data- attribute of the element #approve. It is sent, with the
// digits that the person typed when their device shows some, and nothing else. An
// approval changes nothing by itself: whoever asked is still waiting for it, on the page
// that the person came from or on their device.
import { awaitLink } from "./link.js";
import { failures, post, take, touchPasskey } from "./page.js";

const page = document.getElementById("approve");
const { request, from } = page.dataset;
const heading = page.querySelector("h1");
const actions = page.querySelector(".actions");
const [approve, decline] = actions.querySelectorAll("button");
const digits = document.getElementById("digits");

Object.assign(failures, {
	request_of_another: "This request is not yours to approve. Nothing was changed.",
	address_not_shown: "You cannot approve this yet, because you came in by the link of an invitation. Sign in once by email or through the directory, and add a passkey. Then try again here.",
	number_missing: "Type the six digits that your device shows.",
	number_wrong: "That is not the number that your device shows. Nothing was approved. After five wrong tries this request ends.",
});

// show puts what became of the request in place of what was asked. Whoever uses the
// page without seeing it hears it.
function show(words) {
	const news = document.createElement("p");
	news.className = "ask";
	news.textContent = words;
	news.tabIndex = -1;
	page.replaceChildren(heading, news);
	news.focus();
}

// place puts the reason of a failure over the buttons. A request that was answered in
// another tab, or that was left too long, is drawn anew: the node knows which it was.
// What is wrong with the digits stands at their field, where the person is again.
function place(failure, code) {
	if (code === "approval_ended") {
		location.reload();
		return;
	}
	if (code !== "number_wrong" && code !== "number_missing") {
		actions.before(failure);
		return;
	}
	digits.parentElement.after(failure);
	if (code === "number_wrong") {
		digits.value = "";
	}
	digits.focus();
}

if (digits) {
	digits.oninput = () => {
		digits.value = digits.value.replace(/\D/g, "").slice(0, 6);
	};
	digits.onkeydown = ({ key }) => {
		if (key === "Enter") {
			approve.click();
		}
	};
}

approve.onclick = () =>
	take(async () => {
		const { approved, linkKey } = await touchPasskey({ purpose: "approve", request, number: digits?.value });
		if (!approved) {
			throw new Error("the answer does not say that the request was approved");
		}
		show(from === "device"
			? "Approved. Go back to your device, which finishes it."
			: "Approved. Go back to the page you came from, which finishes it.");
		if (linkKey) {
			awaitLink(page, request, linkKey);
		}
	}, place);

decline.onclick = () =>
	take(async () => {
		await post("/approve/decline", { request });
		show("Declined. Nothing was changed.");
	}, place);
