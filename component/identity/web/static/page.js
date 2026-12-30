// What the scripts of the node's own pages share: the touch of a passkey, the
// making of one, a request to the node, and one step at a time.
//
// THE PROMPT'S OPTIONS COME FROM THE NODE, for what the page itself asks. What a
// passkey signs names this host, and not the page on it. A page that prompted
// with options from anywhere else, its address or another window, would have the
// person sign for whoever wrote them.

// What a person is told, by the node's code for what went wrong: a sentence, or
// the parts of one that has a name in it. A page adds what only it can meet. For
// any other code they get the node's own sentence, and the reference it asks for.
export const failures = {
	assertion_rejected: "This passkey is not accepted here.",
	challenge_expired: "That took too long. Please try again.",
	challenge_not_found: "That took too long. Please try again.",
	no_place: "You have no place in this organization, so you cannot do this here.",
	person_inactive: "You no longer have access here.",
	rate_limited: "There were too many attempts. Please try again later.",
};

// Told is an error whose words are for the person. It has the node's code and its
// answer when it was the node that refused.
export class Told extends Error {
	constructor(words, code, answer) {
		super();
		this.words = words;
		this.code = code;
		this.answer = answer;
	}
}

function bytes(base64url) {
	const base64 = base64url.replaceAll("-", "+").replaceAll("_", "/");
	return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

function base64url(buffer) {
	const base64 = btoa(String.fromCharCode(...new Uint8Array(buffer)));
	return base64.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

// post sends one request to the node. No page signs the browser in, so no cookie
// goes along and none is kept. authorization is the header that shows what the page may
// do, where a request asks for one.
export function post(path, body, authorization) {
	return send(path, body, authorization, "omit");
}

// postHere is post for a letter, which works in the browser that asked for it. The cookie
// that tells the node which one that is goes along. It signs nobody in. signal gives the request
// up, where a page does not wait for ever: an answer that comes later changes no cookie.
export function postHere(path, body, signal) {
	return send(path, body, undefined, "same-origin", signal);
}

async function send(path, body, authorization, credentials, signal) {
	const response = await fetch(path, {
		method: "POST",
		credentials,
		signal,
		headers: { "Content-Type": "application/json", ...(authorization && { Authorization: authorization }) },
		body: JSON.stringify(body),
	});
	const answer = await response.json();
	if (!answer.success) {
		// What the node could not read now it may read at the next try.
		const says = answer.errorCode === "lookup_failed" ? "Something went wrong. Please try again. Reference:" : answer.error;
		throw new Told(failures[answer.errorCode ?? answer.error] ?? `${says} ${answer.errorId}`, answer.errorCode, answer);
	}
	return answer;
}

// touchPasskey has the person touch their passkey for what the page asks, and
// returns what the node answers to it. unused is what somebody reads who used none.
export async function touchPasskey(ask, unused = "No passkey was used. Please try again. If you have none here yet, ask an administrator for a link that adds one.") {
	if (!window.PublicKeyCredential) {
		throw new Told("This browser cannot use passkeys. Please open the page in another one.");
	}
	const { challengeId, requestOptions } = await post("/auth/webauthn/login/begin", ask);
	const { challenge, ...options } = requestOptions.publicKey;
	const passkey = await navigator.credentials
		.get({ publicKey: { ...options, challenge: bytes(challenge) } })
		.catch(() => {
			// The browser says the same of somebody who cancelled and of somebody who has none.
			throw new Told(unused);
		});
	const { clientDataJSON, authenticatorData, signature, userHandle } = passkey.response;
	return post("/auth/webauthn/login/finish", {
		challengeId,
		credential: {
			id: passkey.id,
			rawId: base64url(passkey.rawId),
			type: passkey.type,
			clientExtensionResults: passkey.getClientExtensionResults(),
			response: {
				clientDataJSON: base64url(clientDataJSON),
				authenticatorData: base64url(authenticatorData),
				signature: base64url(signature),
				userHandle: userHandle && base64url(userHandle),
			},
		},
	});
}

const begin = (authorization, signal) => send("/auth/webauthn/register/begin", {}, authorization, "omit", signal);

// addPasskey has the browser make a passkey, for the person whom authorization names to the
// node. The node says for whom it is and where it works. Whether the browser can make one is
// for the page to ask, before the person does anything on it. begun is what the node said, where
// a page asked it ahead of the press (passkeyAhead).
export async function addPasskey(authorization, begun) {
	const { challengeId, creationOptions } = begun ?? (await begin(authorization));
	const { challenge, user, excludeCredentials = [], ...options } = creationOptions.publicKey;
	const passkey = await navigator.credentials
		.create({
			publicKey: {
				...options,
				challenge: bytes(challenge),
				user: { ...user, id: bytes(user.id) },
				excludeCredentials: excludeCredentials.map((known) => ({ ...known, id: bytes(known.id) })),
			},
		})
		.catch(() => {
			throw new Told("No passkey was added. Please try again.");
		});
	const { clientDataJSON, attestationObject } = passkey.response;
	return post("/auth/webauthn/register/finish", {
		challengeId,
		credential: {
			id: passkey.id,
			rawId: base64url(passkey.rawId),
			type: passkey.type,
			clientExtensionResults: passkey.getClientExtensionResults(),
			response: {
				clientDataJSON: base64url(clientDataJSON),
				attestationObject: base64url(attestationObject),
				transports: passkey.response.getTransports?.() ?? [],
			},
		},
	}, authorization);
}

// passkeyAhead is addPasskey for the page that follows a letter, which can ask the node ahead of
// the press: Safari makes a passkey only right after a press, and not after a request. What it
// keeps is good for one press. A device may put a new passkey in the place of the one that it has,
// so nothing is kept that the node may refuse by then: the letter's code is good for five minutes,
// and nothing is kept for longer than four, or from before the page was left. A press for which
// nothing is there asks by itself.
export function passkeyAhead(authorization) {
	const until = Date.now() + 4 * 60 * 1000;
	let kept, asking;
	const drop = () => {
		asking?.abort();
		asking = undefined;
		kept = undefined;
	};
	// ask never fails, and is given up after so many seconds. The letter is used up by then, so the
	// page must not hang on it. When it got nothing it asks once more, and nobody waits for that.
	async function ask(seconds = 5) {
		drop();
		if (Date.now() >= until) {
			return;
		}
		const mine = new AbortController();
		asking = mine;
		const late = setTimeout(() => mine.abort(), seconds * 1000);
		try {
			const begun = await begin(authorization, mine.signal);
			if (asking === mine) {
				kept = begun;
			}
		} catch {
			if (asking === mine && seconds === 5) {
				ask(30);
			}
		} finally {
			clearTimeout(late);
		}
	}
	async function add() {
		const begun = Date.now() < until ? kept : undefined;
		drop();
		try {
			return await addPasskey(authorization, begun);
		} catch (error) {
			const asked = ask();
			if (error instanceof Told && !error.answer) {
				await asked; // the browser made none, and the person may press again at once
			}
			throw error;
		}
	}
	document.addEventListener("visibilitychange", () => {
		if (document.visibilityState === "visible") {
			ask();
		}
	});
	window.addEventListener("pageshow", ({ persisted }) => {
		if (persisted) {
			ask();
		}
	});
	return { ask, add };
}

const failure = document.createElement("p");
failure.className = "failure";
failure.setAttribute("role", "alert");

function setDisabled(disabled) {
	for (const control of document.querySelectorAll("button, fieldset, input")) {
		control.disabled = disabled;
	}
}

// take does one step at a time: nothing on the page can be used while it runs,
// or after it has done what it was for. When it fails, the person is back at what
// they pressed, and place puts the reason on the page where they see it.
export async function take(step, place) {
	const pressed = document.activeElement;
	setDisabled(true);
	failure.remove();
	try {
		await step();
	} catch (error) {
		const words = error instanceof Told ? error.words : "Something went wrong. Please try again.";
		failure.replaceChildren(...[words].flat());
		setDisabled(false);
		pressed.focus();
		place(failure, error.code, error.answer);
	}
}

// named is a name among the page's own words. Whichever way its characters run,
// they turn none of those words.
export function named(name) {
	const made = document.createElement("bdi");
	made.textContent = name;
	return made;
}

// accountName is an account as the pages call it. Names are not unique: id comes
// beside the name when the name alone does not say which account it is.
export function accountName(name, id) {
	const account = document.createElement("span");
	account.append(named(name));
	if (id) {
		const which = document.createElement("small");
		which.textContent = id;
		account.append(" ", which);
	}
	return account;
}
