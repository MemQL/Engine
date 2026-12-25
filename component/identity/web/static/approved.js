// The script of the page that says a request was approved. A browser may drop the tab in
// which a person touched their passkey, while they are with their assistant, and load it
// again when they come back. This goes on waiting for the link of the approved change. In
// any other tab there is nothing to ask with, and the page stays as it is.
import { awaitLink } from "./link.js";

const page = document.getElementById("approved");
awaitLink(page, page.dataset.request);
