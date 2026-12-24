// The script of the page on which a tool on the person's own computer asks to sign in as
// them. What the server checked is in the data- attributes of the element #tool.
//
// The button has the person touch their passkey and hands its answer to the node. The
// node answers with the callback of the tool and, in it, the code that signs the tool in.
//
// THE PAGE NEVER GOES TO THAT ADDRESS. It takes the answer out and sends it to the tool
// as a form, so the code stands in no address: not where the person sees it, not in what
// the browser remembers, and nowhere that somebody could ask them to copy it from.
import { take, Told, touchPasskey } from "./page.js";

const page = document.getElementById("tool");
const asked = page.dataset;
const actions = page.querySelector(".actions");

// handOver sends the tool what the node answered: the code, the tool's state and, where
// the node says it, who answers. The browser leaves the page with it. The form goes from
// the page as soon as it is sent, and the code with it.
//
// Safari can ask the person first whether to send a form to an http address, and no event
// tells the page of a no. So whoever is still here after some seconds gets the button
// back, with words that hold while the question stands and after a no.
async function handOver(redirectTo) {
	const answer = new URL(redirectTo).searchParams;
	const form = document.createElement("form");
	form.method = "post";
	form.action = asked.callback;
	for (const name of ["code", "state", "iss"]) {
		if (answer.has(name)) {
			const field = document.createElement("input");
			field.type = "hidden";
			field.name = name;
			field.value = answer.get(name);
			form.append(field);
		}
	}
	document.body.append(form);
	form.submit();
	form.remove();
	await new Promise((resolve) => setTimeout(resolve, 3000));
	throw new Told("Your browser has not left this page yet. If it asks about a non-secure form, press Send. If you said no there and the tool still waits, sign in again.");
}

actions.querySelector("button").onclick = () =>
	take(
		async () => {
			const { redirectTo } = await touchPasskey({
				clientId: asked.clientId,
				redirectUri: asked.callback,
				state: asked.state,
				codeChallenge: asked.codeChallenge,
				codeChallengeMethod: asked.codeChallengeMethod,
			});
			await handOver(redirectTo);
		},
		(failure) => actions.before(failure),
	);
