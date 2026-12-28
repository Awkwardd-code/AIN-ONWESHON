document.addEventListener("DOMContentLoaded", () => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

  document.querySelectorAll("[data-password-toggle]").forEach((button) => {
    button.addEventListener("click", () => {
      const input = button.parentElement.querySelector("input");
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
      button.textContent = input.type === "password" ? "দেখুন" : "লুকান";
    });
  });
  document.querySelectorAll("[data-demo-form]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      if (!form.checkValidity()) {
        form.reportValidity();
        return;
      }
      const note = form.querySelector(".form-note") || form.querySelector("span");
      if (note) note.textContent = "এই প্রদর্শনীতে ফিচারটি সক্রিয় নয়; বর্তমান তথ্য সংরক্ষণ করা হয়নি।";
    });
  });

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      if (!window.confirm(form.dataset.confirm)) event.preventDefault();
    });
  });

  document.querySelectorAll(".auth-form").forEach((form) => {
    form.addEventListener("submit", () => {
      const button = form.querySelector('button[type="submit"],button:not([type])');
      if (button) {
        button.disabled = true;
        button.dataset.originalText = button.textContent;
        button.textContent = "প্রক্রিয়াধীন…";
      }
    });
  });

  document.querySelectorAll(".auth-form input[name='password']").forEach((input) => {
    const meter = input.closest("form").querySelector("[data-password-meter]");
    if (!meter) return;
    input.addEventListener("input", () => {
      const length = Array.from(input.value).length;
      const strength = length < 12 ? 0 : length < 16 ? 1 : 2;
      const fill = meter.querySelector("span");
      const label = meter.querySelector("small");
      fill.dataset.strength = String(strength);
      label.textContent = length < 12
        ? `কমপক্ষে ১২ অক্ষর প্রয়োজন (${length}/১২)`
        : length < 16 ? "ন্যূনতম দৈর্ঘ্য পূরণ হয়েছে" : "দীর্ঘ পাসওয়ার্ড ব্যবহার করছেন";
    });
  });

  const sessions = document.getElementById("active-sessions");
  if (sessions) {
    const renderSessions = async () => {
      sessions.textContent = "সক্রিয় সেশন লোড হচ্ছে…";
      try {
        const response = await fetch(sessions.dataset.sessionsUrl, { credentials: "same-origin", cache: "no-store" });
        if (!response.ok) throw new Error("session-list");
        const items = await response.json();
        sessions.replaceChildren();
        if (!items.length) {
          sessions.textContent = "কোনো সক্রিয় সেশন পাওয়া যায়নি।";
          return;
        }
        items.forEach((item) => {
          const article = document.createElement("article");
          article.className = "session-item";
          const details = document.createElement("div");
          const title = document.createElement("strong");
          title.textContent = `${item.device_name} · ${item.browser}`;
          const info = document.createElement("p");
          info.textContent = `${item.operating_system} · IP: ${item.ip_address} · প্রবেশ: ${new Date(item.created_at).toLocaleString("bn-BD")} · শেষ কার্যক্রম: ${new Date(item.last_activity_at).toLocaleString("bn-BD")}`;
          const badge = document.createElement("span");
          badge.textContent = item.current ? "এই ডিভাইস" : "সক্রিয়";
          details.append(title, info, badge);
          article.append(details);
          if (!item.current) {
            const revoke = document.createElement("button");
            revoke.type = "button";
            revoke.className = "auth-secondary";
            revoke.textContent = "সেশন বাতিল";
            revoke.addEventListener("click", async () => {
              revoke.disabled = true;
              try {
                const result = await fetch(`/api/v1/account/sessions/${encodeURIComponent(item.id)}`, {
                  method: "DELETE", credentials: "same-origin", headers: { "X-CSRF-Token": csrfToken }
                });
                if (!result.ok) throw new Error("session-revoke");
                await renderSessions();
              } catch {
                revoke.disabled = false;
                revoke.textContent = "আবার চেষ্টা করুন";
              }
            });
            article.append(revoke);
          }
          sessions.append(article);
        });
      } catch {
        sessions.textContent = "সক্রিয় সেশন আনা যায়নি। পৃষ্ঠা রিফ্রেশ করে আবার চেষ্টা করুন।";
      }
    };
    renderSessions();
  }

  const activity = document.getElementById("security-activity");
  if (activity) {
    fetch(activity.dataset.activityUrl, { credentials: "same-origin", cache: "no-store" })
      .then((response) => {
        if (!response.ok) throw new Error("activity");
        return response.json();
      })
      .then((events) => {
        activity.replaceChildren();
        if (!events.length) {
          activity.textContent = "এখনো কোনো নিরাপত্তা কার্যক্রম নেই।";
          return;
        }
        const list = document.createElement("ul");
        events.forEach((event) => {
          const item = document.createElement("li");
          const label = document.createElement("strong");
          const titles = {
            login_successful: "লগইন সফল", login_failed: "লগইন ব্যর্থ",
            google_login: "Google দিয়ে প্রবেশ", google_account_linked: "Google অ্যাকাউন্ট সংযুক্ত",
            google_account_unlinked: "Google অ্যাকাউন্ট বিচ্ছিন্ন", email_changed: "ইমেইল ঠিকানা পরিবর্তন",
            password_reset_requested: "পাসওয়ার্ড রিসেট অনুরোধ", password_reset_completed: "পাসওয়ার্ড রিসেট",
            password_changed: "পাসওয়ার্ড পরিবর্তন", session_created: "নতুন সেশন তৈরি",
            session_revoked: "সেশন বাতিল", other_sessions_revoked: "অন্যান্য সেশন বাতিল", logout_all: "সব সেশন থেকে লগআউট"
          };
          label.textContent = titles[event.event_type] || "নিরাপত্তা কার্যক্রম";
          const date = document.createElement("span");
          date.textContent = ` · ${new Date(event.created_at).toLocaleString("bn-BD")}`;
          item.append(label, date);
          list.append(item);
        });
        activity.append(list);
      })
      .catch(() => { activity.textContent = "নিরাপত্তা কার্যক্রম লোড করা যায়নি।"; });
  }
});
