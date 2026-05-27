const rings = document.querySelectorAll(".confidence-ring");

rings.forEach((ring) => {
    const target = Number(ring.dataset.score || 0);
    let current = 0;
    const step = () => {
        current = Math.min(target, current + 2);
        ring.style.setProperty("--animated-score", current);
        if (current < target) {
            requestAnimationFrame(step);
        }
    };
    requestAnimationFrame(step);
});

if (window.lucide) {
    window.lucide.createIcons();
}
