// SECURITY: Escape all user-controlled strings before inserting into innerHTML
    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;');
    }

    function syncNavbarState() {
      const navContainer = document.getElementById("navbar-controls");

      if (!navContainer) return;

      const loggedUser = JSON.parse(localStorage.getItem("active_user"));

      if (loggedUser) {

        // SECURITY: escapeHtml on loggedUser.name
        navContainer.innerHTML = `
          <span class="user-greeting">
            Hi, ${escapeHtml(loggedUser.name)}
          </span>

          <a href="index.html" id="nav-left-btn" class="login">
            Checkout
          </a>

          <a
            href="#"
            id="nav-right-btn"
            class="login"
            data-logout="true"
          >
            Log-out
          </a>
        `;

      } else {

        navContainer.innerHTML = `
          <a href="index.html" id="nav-left-btn" class="login">
            Checkout
          </a>

          <a href="login.html" id="nav-right-btn" class="login">
            Log-in
          </a>

          <a
            href="signup.html"
            id="nav-extra-btn"
            class="signup nav-active-page"
          >
            Sign-up
          </a>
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

    // SECURITY: Require a strong password
    function isStrongPassword(password) {
      return (
        password.length >= 12 &&
        /[a-z]/.test(password) &&
        /[A-Z]/.test(password) &&
        /[0-9]/.test(password) &&
        /[^A-Za-z0-9]/.test(password)
      );
    }

    document.getElementById('signup-form').addEventListener('submit', function(e) {

      e.preventDefault();

      const password =
        document.getElementById('signup-password').value;

      // SECURITY: Only allow strong passwords
      if (!isStrongPassword(password)) {
        alert(
          'Password must be at least 12 characters and contain an uppercase letter, lowercase letter, number, and special character.'
        );

        return;
      }

      const userData = {
        name: document.getElementById('signup-name').value,
        email: document.getElementById('signup-email').value,
        password: password
      };

      fetch('/api/signup', {
        method: 'POST',

        headers: {
          'Content-Type': 'application/json'
        },

        body: JSON.stringify(userData)
      })

      .then(response => response.json())

      .then(result => {

        if (result.success) {

          alert(result.message);

          window.location.href = 'verify-email.html';

        } else {

          alert('Error: ' + result.message);

        }
      })

      .catch(error => {

        console.error(
          'Database connection crash:',
          error
        );

      });

    });

    document.addEventListener(
      "DOMContentLoaded",
      syncNavbarState
    );



document.addEventListener('click', event => {
    if (event.target.closest('[data-logout]')) { event.preventDefault(); logoutUser(); }
  });
