(function () {
  "use strict";

  function setupFilters() {
    var groups = new Set();
    document.querySelectorAll("[data-filter-input]").forEach(function (el) {
      groups.add(el.dataset.filterInput);
    });
    groups.forEach(function (group) {
      var input = document.querySelector('[data-filter-input="' + group + '"]');
      var select = document.querySelector('[data-filter-status="' + group + '"]');
      var rows = Array.prototype.slice.call(
        document.querySelectorAll('[data-filter-row="' + group + '"]')
      );
      function apply() {
        var term = input ? input.value.trim().toLowerCase() : "";
        var status = select ? select.value : "";
        rows.forEach(function (row) {
          var haystack = (row.dataset.search || row.textContent || "").toLowerCase();
          var rowStatus = row.dataset.status || "";
          var matches = (!term || haystack.indexOf(term) !== -1) &&
            (!status || rowStatus === status);
          row.classList.toggle("is-hidden", !matches);
        });
      }
      if (input) input.addEventListener("input", apply);
      if (select) select.addEventListener("change", apply);
    });
  }

  function setupLivePolling() {
    var host = document.querySelector("[data-live-project]");
    if (!host || !window.fetch) return;
    var projectId = host.dataset.liveProject;
    var indicator = document.querySelector("[data-live-indicator]");
    var lastHash = null;

    function setIndicator(active) {
      if (!indicator) return;
      indicator.dataset.state = active ? "running" : "idle";
      indicator.textContent = active ? "live · active" : "live · idle";
    }

    function poll() {
      fetch("/api/projects/" + encodeURIComponent(projectId) + "/summary", {
        headers: { Accept: "application/json" },
        cache: "no-store"
      })
        .then(function (response) {
          if (!response.ok) throw new Error("summary unavailable");
          return response.json();
        })
        .then(function (data) {
          setIndicator(Boolean(data.active));
          if (lastHash === null) {
            lastHash = data.state_hash;
            return;
          }
          if (data.state_hash !== lastHash) {
            window.location.reload();
          }
        })
        .catch(function () {
          /* Transient network/API errors are ignored; next poll retries. */
        });
    }

    poll();
    window.setInterval(poll, 5000);
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupFilters();
    setupLivePolling();
  });
})();
