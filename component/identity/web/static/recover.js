// The script of the page on which somebody who cannot sign in any more adds a passkey with
// their recovery key.
//
// The key stays in the field and goes to the node in a header. Where it opens nothing yet, the
// node says when it will: the page tells the person that, and what calls it off.
import { addPasskey, failures, take, Told } from "./page.js";

const page = document.getElementById("recover");
const heading = page.querySelector("h1");
const actions = page.querySelector(".actions");
const key = actions.querySelector("input");
const add = actions.querySelector("button");
const signIn = document.getElementById("sign-in");

Object.assign(failures, {
	recovery_invalid: "This is not a recovery key of this instance. Please check that you have all of it.",
	recovery_already_redeemed: "This recovery key is used up. Each one works once. If you have just made a passkey with it, sign in with that one.",
	recovery_deactivated: "This recovery key is over, because a newer one took its place or the instance has another owner.",
	recovery_called_off: "Somebody signed in as you just now, which called this off. Nothing was changed.",
	account_not_active: "You no longer have access here.",
	persist_failed: "Your new passkey could not be stored. Please try again.",
});

function paragraph(className, ...parts) {
	const made = document.createElement("p");
	made.className = className;
	made.append(...parts);
	return made;
}

// at is a time as the person's own browser writes times.
function at(time) {
	const made = document.createElement("time");
	made.dateTime = time;
	made.textContent = new Date(time).toLocaleString(undefined, { dateStyle: "full", timeStyle: "short" });
	return made;
}

// show puts something else in place of what the page said. Whoever uses the page without
// seeing it hears it.
function show(news, ...more) {
	news.tabIndex = -1;
	page.replaceChildren(heading, news, ...more);
	news.focus();
}

// waits is the end of the page while the key opens nothing. A day that nobody says when it
// is over is a failure, and not a day that is.
function waits({ opensAt, letterOwed, calledOffAt }) {
	if (letterOwed) {
		show(paragraph("ask", "This key opens nothing yet."),
			paragraph("", "As far as this instance knows, you can still sign in without it. So it waits for a day, which begins once the letter that tells you so has gone out. It has not yet, and it is tried again and again."),
			paragraph("", "Come back here with the same key later, to read when it opens. If no letter goes out at all, tell whoever runs the instance."));
		return;
	}
	if (!opensAt) {
		throw new Error("the answer has no time");
	}
	show(paragraph("ask", "This key opens nothing yet."),
		paragraph("", "As far as this instance knows, you can still sign in without it. So it opens nothing before ", at(opensAt), "."),
		paragraph("", "Come back here with the same key after that. The owners are told, and any sign-in of yours before then calls it off."),
		calledOffAt ? paragraph("hint", "The time before this was called off by a sign-in: ", at(calledOffAt), ". If it was not you, somebody else can sign in as you.") : "");
}

if (!window.PublicKeyCredential) {
	actions.replaceWith(paragraph("", "This browser cannot make a passkey. Open this page in another one."));
} else {
	add.onclick = () =>
		take(async () => {
			const typed = key.value.trim();
			if (!typed) {
				throw new Told("Type your recovery key first.");
			}
			try {
				await addPasskey(`Recovery ${typed}`);
			} catch (error) {
				if (error.code !== "recovery_waits") {
					throw error;
				}
				waits(error.answer);
				return;
			}
			signIn.hidden = false;
			show(paragraph("ask", "Your passkey is added."), signIn);
		}, (failure) => actions.before(failure));
	key.onkeydown = ({ key: pressed }) => {
		if (pressed === "Enter") {
			add.click();
		}
	};
}
