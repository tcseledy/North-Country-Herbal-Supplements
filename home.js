// SECURITY: Converts special HTML characters into safe entities before inserting text into innerHTML.
    // This helps prevent HTML injection when displaying user-controlled information.
    function escapeHtml(str) {
      return String(str)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
    }

    // Creates an empty shopping cart in localStorage if one does not already exist.
    // localStorage preserves the cart when the user refreshes or navigates between pages.
    if (!localStorage.getItem('user_cart')) {
      localStorage.setItem('user_cart', JSON.stringify([]));
    }

    // Stores product information in one catalog so the modal and shopping cart use consistent data.
    // Each product contains an icon, price, and description, indexed by its product name.
    const PRODUCT_DETAILS = {
      "Organic Ashwagandha": { icon: "🌱", price: 9.99, desc: "A powerful adaptogenic herb sourced natively to help your body manage stress, stabilize mood, balance cortisol parameters, and enhance absolute daily stamina levels naturally." },
      "Lion's Mane Extract": { icon: "🍄", price: 12.50, desc: "Premium wood-grown fungal extract formula designed specifically to maximize cognitive neurological performance, support brain cell regeneration, and clear chronic mental fog." },
      "Herbal Sleep Tea Blend": { icon: "🍵", price: 14.99, desc: "A calming, caffeine-free infusion of organic chamomile, valerian root, and lavender fields formulated to transition your mind smoothly into deep, restorative REM sleep cycles." },
      "Raw Local Propolis": { icon: "🐝", price: 9.99, desc: "Pure resinous hive extraction packed full of natural antioxidant flavonoids to fortify immune defense mechanisms and accelerate biological recovery speeds." },
      "Raw Wildflower Honey": { icon: "🍯", price: 14.99, desc: "Premium unfiltered wildflower honey harvested from natural beehives, rich in naturally occurring antioxidants and floral nutrients." },
      "Organic Bee Pollen": { icon: "🌼", price: 19.99, desc: "Naturally harvested bee pollen granules containing plant proteins, essential amino acids, vitamins, and minerals to support everyday nutritional wellness." }
    };

    // Stores the Bootstrap modal instance so other functions can open and close it.
    // It is initialized after the HTML document has finished loading.
    let bootstrapModalInstance = null;

    // Updates the navigation bar depending on whether the user is logged in.
    // The active_user object is read from localStorage and used to display account controls.
    function syncNavbarState() {
      const navContainer = document.getElementById("navbar-controls");
      if (!navContainer) return;

      // Reads the stored user information; invalid JSON is treated as a logged-out state.
      let loggedUser = null;
      try {
        loggedUser = JSON.parse(localStorage.getItem("active_user"));
      } catch (e) {
        loggedUser = null;
      }

      if (loggedUser) {
        // SECURITY: Escapes the user's name before inserting it into the navigation HTML.
        // Logged-in users can access checkout or log out of their account.
        navContainer.innerHTML = `
          <span class="user-greeting">Hi, ${escapeHtml(loggedUser.name)}</span>
          <a href="index.html" class="login">Checkout</a>
          <a href="#" class="login" data-logout="true">Log-out</a>
        `;
      } else {
        // Logged-out users are given links to checkout, log in, or create an account.
        navContainer.innerHTML = `
          <a href="index.html" class="login">Checkout</a>
          <a href="login.html" class="login">Log-in</a>
          <a href="signup.html" class="signup">Sign-up</a>
        `;
      }
    }

    // Logs the user out by removing their locally stored account information.
    // Reloading the page causes the navigation bar to display the logged-out links.
    // A real authentication system must also invalidate the session on the server.
    async function logoutUser() {
      try {
        const result = await fetch('/api/logout', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'});
        if (!result.ok) throw new Error('Logout failed. Please try again.');
        localStorage.removeItem('active_user'); window.location.reload();
      } catch (error) { alert(error.message); }
    }

    // Adds a selected product to the shopping cart stored in localStorage.
    // itemName identifies the product; itemPrice is retained for compatibility with the buttons.
    function addToCart(itemName, itemPrice) {
      // SECURITY: Rejects product names that are not present in the product catalog.
      const product = PRODUCT_DETAILS[itemName];
      if (!product || !catalogLoaded) return;

      // Reads the existing cart and resets it if the stored data is invalid.
      let currentCart = [];
      try {
        currentCart = JSON.parse(localStorage.getItem('user_cart')) || [];
        if (!Array.isArray(currentCart)) currentCart = [];
      } catch (e) {
        currentCart = [];
      }

      // SECURITY: Uses the catalog price instead of trusting the price passed by the HTML button.
      // A production checkout server must independently validate the product and price.
      currentCart.push({ name: itemName, price: product.price });

      // Saves the updated cart as JSON and confirms the addition to the user.
      localStorage.setItem('user_cart', JSON.stringify(currentCart));
      alert(`Added ${itemName} to your cart!`);
    }

    // Handles Add to Cart clicks directly from the storefront product cards.
    // stopPropagation() prevents the card's click handler from opening the product modal.
    function handleInlineAddToCart(e, itemName, itemPrice) {
      e.stopPropagation();
      addToCart(itemName, itemPrice);
    }

    // Opens the product modal and fills it with information from PRODUCT_DETAILS.
    // The productName parameter identifies which product the user selected.
    function openProductModal(e, productName) {
      e.stopPropagation();

      // Retrieves the product and stops if the product name is not recognized.
      const item = PRODUCT_DETAILS[productName];
      if (!item || !catalogLoaded) return;

      // SECURITY: textContent inserts product information as text rather than executable HTML.
      // toFixed(2) formats prices consistently with two decimal places.
      document.getElementById("modal-icon").textContent = item.icon;
      document.getElementById("modal-title").textContent = productName;
      document.getElementById("modal-price").textContent = `$${item.price.toFixed(2)}`;
      document.getElementById("modal-description").textContent = item.desc;

      // Creates an Add to Cart button for the selected product inside the modal.
      const actionContainer = document.getElementById("modal-action-container");
      actionContainer.innerHTML = `<button class="pay-btn" id="modal-submit-btn">Add to Cart - $${item.price.toFixed(2)}</button>`;

      // Connects the modal button to the cart function and closes the modal afterward.
      document.getElementById("modal-submit-btn").onclick = function(btnEvent) {
        btnEvent.stopPropagation();
        addToCart(productName, item.price);
        if (bootstrapModalInstance) bootstrapModalInstance.hide();
      };

      // Displays the Bootstrap modal once its contents have been updated.
      if (bootstrapModalInstance) {
        bootstrapModalInstance.show();
      }
    }

    // Runs after the HTML document has been parsed so all required elements exist.
    // Initializes the navigation bar and creates the Bootstrap modal instance.
    document.addEventListener("DOMContentLoaded", () => {
      syncNavbarState();
      const modalEl = document.getElementById("product-modal");
      if (modalEl) {
        bootstrapModalInstance = new bootstrap.Modal(modalEl);
      }
    });

document.querySelector('[data-handler="0"]').addEventListener('click', event => { openProductModal(event, 'Organic Ashwagandha'); });
document.querySelector('[data-handler="1"]').addEventListener('click', event => { handleInlineAddToCart(event, 'Organic Ashwagandha', 9.99); });
document.querySelector('[data-handler="2"]').addEventListener('click', event => { openProductModal(event, 'Lion\'s Mane Extract'); });
document.querySelector('[data-handler="3"]').addEventListener('click', event => { handleInlineAddToCart(event, 'Lion\'s Mane Extract', 12.50); });
document.querySelector('[data-handler="4"]').addEventListener('click', event => { openProductModal(event, 'Herbal Sleep Tea Blend'); });
document.querySelector('[data-handler="5"]').addEventListener('click', event => { handleInlineAddToCart(event, 'Herbal Sleep Tea Blend', 14.99); });
document.querySelector('[data-handler="6"]').addEventListener('click', event => { openProductModal(event, 'Raw Local Propolis'); });
document.querySelector('[data-handler="7"]').addEventListener('click', event => { handleInlineAddToCart(event, 'Raw Local Propolis', 9.99); });
document.querySelector('[data-handler="8"]').addEventListener('click', event => { openProductModal(event, 'Raw Wildflower Honey'); });
document.querySelector('[data-handler="9"]').addEventListener('click', event => { handleInlineAddToCart(event, 'Raw Wildflower Honey', 14.99); });
document.querySelector('[data-handler="10"]').addEventListener('click', event => { openProductModal(event, 'Organic Bee Pollen'); });
document.querySelector('[data-handler="11"]').addEventListener('click', event => { handleInlineAddToCart(event, 'Organic Bee Pollen', 19.99); });
document.addEventListener('click', event => {
    if (event.target.closest('[data-logout]')) { event.preventDefault(); logoutUser(); }
  });

    let catalogLoaded = false;
    document.querySelectorAll('.add-to-cart-btn').forEach(button => button.disabled = true);
    fetch('/api/catalog').then(r => {if (!r.ok) throw new Error(); return r.json();}).then(({products}) => {
      for (const name of Object.keys(PRODUCT_DETAILS)) {
        if (!Object.hasOwn(products, name)) delete PRODUCT_DETAILS[name];
        else PRODUCT_DETAILS[name].price = products[name] / 100;
      }
      document.querySelectorAll('.product-card').forEach(card => {
        const product = PRODUCT_DETAILS[card.querySelector('h3').textContent];
        if (!product) {card.hidden = true; return;}
        card.querySelector('.price').textContent = '$' + product.price.toFixed(2);
        card.querySelector('button').disabled = false;
      });
      catalogLoaded = true;
    }).catch(() => { document.querySelectorAll('.price').forEach(el => el.textContent = 'Catalog unavailable'); });
