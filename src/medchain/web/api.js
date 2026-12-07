/**
 * MedChain AI API client & verified operator session helper.
 */

export async function createViewerSession() {
  const resp = await fetch("/api/auth/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: "viewer" }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || "Unable to initialize viewer session.");
  }
  return data;
}

export async function authenticateOperator(operatorId, credential) {
  const resp = await fetch("/api/auth/session", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ operator_id: operatorId, credential }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || "Invalid operator credentials.");
  }
  return data;
}

export async function postAnalysis(endpoint, body) {
  const resp = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || "Analysis request failed.");
  }
  return data;
}

export async function postProposalAction(token, scenarioKey, proposalId, status) {
  const resp = await fetch("/api/proposals/action", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      scenario_key: scenarioKey,
      proposal_id: proposalId,
      status,
    }),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || "Failed to update proposal status.");
  }
  return data;
}

export async function postResetProposals(token) {
  const resp = await fetch("/api/proposals/reset", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({}),
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || "Failed to reset proposal authorizations.");
  }
  return data;
}
