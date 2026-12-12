// SECURITY: Escape all user-controlled strings before inserting into innerHTML
    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
    }

    function syncNavbarState() {
      const navContainer = document.getElementById("navbar-controls");
      if (!navContainer) return;
      const loggedUser = JSON.parse(localStorage.getItem("active_user"));

      if (loggedUser) {
        // SECURITY: escapeHtml on loggedUser.name
        navContainer.innerHTML = `
          <span class="user-greeting">Hi, ${escapeHtml(loggedUser.name)}</span>
          <a href="index.html" id="nav-left-btn" class="login">Checkout</a>
          <a href="#" id="nav-right-btn" class="login" data-logout="true">Log-out</a>
        `;
      } else {
        navContainer.innerHTML = `
          <a href="index.html" id="nav-left-btn" class="login">Checkout</a>
          <a href="login.html" id="nav-right-btn" class="login nav-active-page">Log-in</a>
          <a href="signup.html" id="nav-extra-btn" class="signup">Sign-up</a>
        `;
      }
    }

    async function logoutUser() {
      try {
        const result = await fetch('/api/logout', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
        if (!result.ok) throw new Error('Logout failed. Please try again.');
        localStorage.removeItem('active_user'); window.location.reload();
      } catch (error) { alert(error.message); }
    }

    document.getElementById('login-form').addEventListener('submit', function(e) {
      e.preventDefault();
      const credentials = {
        email: document.getElementById('login-email').value,
        password: document.getElementById('login-password').value
      };
      fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credentials)
      })
      .then(response => response.json())
      .then(result => {
        if (result.success) {
          localStorage.setItem("active_user", JSON.stringify(result.user));
          alert(result.message);
          window.location.href = 'home.html';
        } else {
          alert('Error: ' + result.message);
        }
      })
      .catch(error => {
        console.error('Authentication failure:', error);
      });
    });

    document.addEventListener("DOMContentLoaded", syncNavbarState);


document.addEventListener('click', event => {
    if (event.target.closest('[data-logout]')) { event.preventDefault(); logoutUser(); }
  });
