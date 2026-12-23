'use strict';

// Shows status messages on the login screen based on the query string.
(function () {
  var params = new URLSearchParams(window.location.search);
  if (params.has('error')) {
    var err = document.getElementById('error');
    if (err) err.hidden = false;
  }
  if (params.has('locked')) {
    var locked = document.getElementById('locked');
    if (locked) locked.hidden = false;
  }
})();
