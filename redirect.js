'use strict';

// Preserve bookmarks and query parameters that a static refresh would drop.
if (location.search || location.hash) {
  const destination = new URL(document.querySelector('link[rel="canonical"]').href);
  const target = new URL(destination.pathname, location.origin);
  target.search = location.search;
  target.hash = location.hash;
  location.replace(target.href);
}
