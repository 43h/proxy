// Kevin's Tech Blog - minimal scripts
(function() {
    'use strict';
    document.addEventListener('DOMContentLoaded', function() {
        var links = document.querySelectorAll('.nav-links a');
        var path = window.location.pathname;
        links.forEach(function(link) {
            link.classList.toggle('active', link.getAttribute('href') === path);
        });
    });
})();
