/* Issuer dashboard interactions */
document.addEventListener("DOMContentLoaded", () => {
  const { getCsrfToken, showToast, escapeHtml, shortHash } = window.ProofChain;

  const issueForm = document.getElementById("issue-form");
  const submitBtn = document.getElementById("issue-submit-btn");
  const issuedPreview = document.getElementById("issued-preview");
  const searchInput = document.getElementById("cert-search");
  const tbody = document.getElementById("cert-table-body");
  const emptyRow = document.getElementById("cert-empty-state");
  const auditBtn = document.getElementById("audit-chain-btn");
  const auditPanel = document.getElementById("audit-result-panel");

  const revokeModal = document.getElementById("revoke-modal");
  const revokeForm = document.getElementById("revoke-form");
  const revokeCertLabel = document.getElementById("revoke-cert-id-label");
  const revokeCertInput = document.getElementById("revoke-cert-id");
  const revokeReasonInput = document.getElementById("revoke-reason");
  const revokeCancelBtn = document.getElementById("revoke-cancel-btn");

  function clearFieldErrors() {
    document.querySelectorAll(".field-error[data-field]").forEach((el) => {
      el.textContent = "";
    });
  }

  function renderStatusBadge(status) {
    const labels = {
      valid: "Valid",
      revoked: "Revoked",
      modified: "Modified",
    };
    const label = labels[status] || status;
    return `<span class="badge badge-${escapeHtml(status)}"><span class="badge-dot"></span>${escapeHtml(label)}</span>`;
  }

  function updateStats(items) {
    const totalEl = document.getElementById("stat-total");
    const validEl = document.getElementById("stat-valid");
    const revokedEl = document.getElementById("stat-revoked");
    const modifiedEl = document.getElementById("stat-modified");
    if (totalEl) totalEl.textContent = String(items.length);
    if (validEl) validEl.textContent = String(items.filter((c) => c.status === "valid").length);
    if (revokedEl) revokedEl.textContent = String(items.filter((c) => c.status === "revoked").length);
    if (modifiedEl) modifiedEl.textContent = String(items.filter((c) => c.status === "modified").length);
  }

  function renderTableRows(items) {
    if (!tbody) return;
    if (!items.length) {
      tbody.innerHTML = "";
      if (emptyRow) emptyRow.hidden = false;
      return;
    }
    if (emptyRow) emptyRow.hidden = true;
    tbody.innerHTML = items
      .map((cert) => {
        const revokeButton =
          cert.status === "valid"
            ? `<button type="button" class="btn btn-danger btn-sm" data-revoke-id="${escapeHtml(cert.certificate_id)}">Revoke</button>`
            : "";
        return `
          <tr>
            <td class="mono">#${escapeHtml(cert.chain_index)}</td>
            <td>
              <div class="mono" style="font-weight:600;color:#e8eef8;">${escapeHtml(cert.certificate_id)}</div>
              <div class="mono text-dim" style="font-size:0.75rem;" title="${escapeHtml(cert.record_hash)}">${escapeHtml(shortHash(cert.record_hash))}</div>
            </td>
            <td>
              <div style="font-weight:600;">${escapeHtml(cert.recipient_name)}</div>
              <div class="text-muted text-sm">${escapeHtml(cert.course_title)}</div>
            </td>
            <td class="text-sm text-muted">${escapeHtml(cert.issue_date)}</td>
            <td>${renderStatusBadge(cert.status)}</td>
            <td>
              <div class="flex-gap">
                <a class="btn btn-secondary btn-sm" href="${escapeHtml(cert.certificate_url)}">View</a>
                <a class="btn btn-secondary btn-sm" href="${escapeHtml(cert.verify_url)}">Verify</a>
                ${revokeButton}
              </div>
            </td>
          </tr>
        `;
      })
      .join("");
  }

  async function refreshCertificates(query = "") {
    const url = query ? `/api/certificates?q=${encodeURIComponent(query)}` : "/api/certificates";
    const resp = await fetch(url, { credentials: "same-origin" });
    if (!resp.ok) {
      showToast("Failed to load certificates.", "error");
      return;
    }
    const data = await resp.json();
    renderTableRows(data.certificates || []);
    if (!query) {
      updateStats(data.certificates || []);
    }
  }

  if (issueForm) {
    issueForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      clearFieldErrors();
      if (submitBtn) {
        submitBtn.disabled = true;
        submitBtn.textContent = "Issuing…";
      }

      const payload = {
        recipient_name: issueForm.recipient_name.value.trim(),
        course_title: issueForm.course_title.value.trim(),
        issuing_org: issueForm.issuing_org.value.trim(),
        issue_date: issueForm.issue_date.value.trim(),
      };

      try {
        const resp = await fetch("/api/certificates", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify(payload),
        });
        const data = await resp.json();
        if (!resp.ok) {
          if (data.fields) {
            Object.entries(data.fields).forEach(([field, msg]) => {
              const el = document.querySelector(`.field-error[data-field="${field}"]`);
              if (el) el.textContent = msg;
            });
          }
          showToast(data.error || "Could not issue certificate.", "error");
          return;
        }

        const cert = data.certificate;
        showToast(`Issued ${cert.certificate_id} and linked to chain.`, "success");
        if (issuedPreview) {
          issuedPreview.hidden = false;
          issuedPreview.innerHTML = `
            <div class="alert alert-success">
              <strong>Certificate issued!</strong>
              <div class="mono mt-1">${escapeHtml(cert.certificate_id)} (Record #${escapeHtml(cert.chain_index)})</div>
              <div class="flex-gap mt-2">
                <a class="btn btn-primary btn-sm" href="${escapeHtml(cert.certificate_url)}">Open Certificate</a>
                <a class="btn btn-secondary btn-sm" href="${escapeHtml(cert.verify_url)}">Verify Page</a>
                <button type="button" class="btn btn-secondary btn-sm" data-copy="${escapeHtml(cert.certificate_id)}">Copy ID</button>
              </div>
            </div>
          `;
        }
        issueForm.recipient_name.value = "";
        issueForm.course_title.value = "";
        await refreshCertificates(searchInput ? searchInput.value.trim() : "");
      } catch (_err) {
        showToast("Network error while issuing certificate.", "error");
      } finally {
        if (submitBtn) {
          submitBtn.disabled = false;
          submitBtn.textContent = "Issue Certificate";
        }
      }
    });
  }

  let searchTimer = null;
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => {
        refreshCertificates(searchInput.value.trim());
      }, 220);
    });
  }

  if (auditBtn && auditPanel) {
    auditBtn.addEventListener("click", async () => {
      auditBtn.disabled = true;
      auditBtn.textContent = "Auditing…";
      try {
        const resp = await fetch("/api/chain/verify");
        const report = await resp.json();
        auditPanel.hidden = false;
        if (report.intact) {
          auditPanel.innerHTML = `
            <div class="alert alert-success">
              <strong>Chain Integrity Verified:</strong> ${escapeHtml(report.message)}
              <div class="mono mt-1" style="font-size:0.78rem;">Head hash: ${escapeHtml(report.head_hash)}</div>
            </div>
          `;
          showToast("Ledger integrity verified.", "success");
        } else {
          const details = (report.broken_records || [])
            .map(
              (b) =>
                `<li class="mono">${escapeHtml(b.certificate_id)} (#${escapeHtml(b.chain_index)}): ${escapeHtml((b.issues || []).join(", "))}</li>`
            )
            .join("");
          auditPanel.innerHTML = `
            <div class="alert alert-error">
              <strong>Integrity Failure Detected:</strong> ${escapeHtml(report.message)}
              <ul class="mt-1" style="margin-bottom:0;padding-left:18px;">${details}</ul>
            </div>
          `;
          showToast("Tampering detected in ledger!", "error");
        }
      } catch (_err) {
        showToast("Failed to run chain audit.", "error");
      } finally {
        auditBtn.disabled = false;
        auditBtn.textContent = "Audit Hash Chain";
      }
    });
  }

  if (tbody && revokeModal) {
    tbody.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-revoke-id]");
      if (!btn) return;
      const cid = btn.getAttribute("data-revoke-id");
      revokeCertInput.value = cid;
      revokeCertLabel.textContent = cid;
      revokeReasonInput.value = "";
      revokeModal.hidden = false;
      revokeReasonInput.focus();
    });
  }

  if (revokeCancelBtn && revokeModal) {
    revokeCancelBtn.addEventListener("click", () => {
      revokeModal.hidden = true;
    });
  }

  if (revokeForm && revokeModal) {
    revokeForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const cid = revokeCertInput.value;
      const reason = revokeReasonInput.value.trim();
      try {
        const resp = await fetch(`/api/certificates/${encodeURIComponent(cid)}/revoke`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": getCsrfToken(),
          },
          body: JSON.stringify({ reason }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          showToast(data.error || "Could not revoke certificate.", "error");
          return;
        }
        revokeModal.hidden = true;
        showToast(`Revoked ${cid}. Original record remains intact.`, "success");
        await refreshCertificates(searchInput ? searchInput.value.trim() : "");
      } catch (_err) {
        showToast("Network error while revoking certificate.", "error");
      }
    });
  }
});
