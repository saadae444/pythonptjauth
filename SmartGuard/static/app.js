document.addEventListener("DOMContentLoaded", () => {

    const loader = document.querySelector(".loading-screen");

    if (loader) {
        setTimeout(() => {
            loader.classList.add("hidden");
        }, 450);
    }

    document.querySelectorAll(".progress > span").forEach((bar) => {

        const target = bar.dataset.value || "0";

        requestAnimationFrame(() => {
            bar.style.width = `${target}%`;
        });
    });

    setTimeout(() => {

        document.querySelectorAll(".flash").forEach((toast) => {

            toast.style.opacity = "0";
            toast.style.transform = "translateX(10px)";

            setTimeout(() => {
                toast.remove();
            }, 300);
        });

    }, 4000);

    document.querySelectorAll(".counter").forEach((el) => {

        const target = Number(el.dataset.target || 0);

        let current = 0;

        const step = Math.max(
            1,
            Math.ceil(target / 45)
        );

        const timer = setInterval(() => {

            current += step;

            if (current >= target) {

                current = target;

                clearInterval(timer);
            }

            el.textContent = String(current);

        }, 18);
    });

    if (window.SMARTGUARD_CHAT_ENABLED) {
        initCyberAssistant();
    }

    initFraudMap();
});


function makeFraudChart(
    canvasId,
    labels,
    values,
    labelName
) {

    const canvas =
        document.getElementById(canvasId);

    if (!canvas || typeof Chart === "undefined") {
        return;
    }

    new Chart(canvas, {

        type: "line",

        data: {

            labels: labels,

            datasets: [

                {
                    label: labelName,

                    data: values,

                    borderColor: "#21d4fd",

                    backgroundColor:
                        "rgba(33,212,253,0.15)",

                    pointBackgroundColor:
                        "#8b5cf6",

                    tension: 0.35,

                    fill: true,
                },
            ],
        },

        options: {

            responsive: true,

            plugins: {
                legend: {
                    labels: {
                        color: "#c7d2fe"
                    }
                }
            },

            scales: {

                x: {
                    ticks: {
                        color: "#a5b4fc"
                    },

                    grid: {
                        color:
                            "rgba(165,180,252,0.1)"
                    }
                },

                y: {
                    ticks: {
                        color: "#a5b4fc"
                    },

                    grid: {
                        color:
                            "rgba(165,180,252,0.1)"
                    }
                },
            },
        },
    });
}


function initCyberAssistant() {

    const shell =
        document.createElement("div");

    shell.className = "ai-shell";

    shell.innerHTML = `
        <button class="ai-fab" id="aiFab">
            AI
        </button>

        <div class="ai-window" id="aiWindow">

            <div class="ai-header">

                <div>
                    SmartGuard AI Assistant
                </div>

                <button
                    id="aiClose"
                    class="ai-close"
                >
                    x
                </button>

            </div>

            <div class="ai-body" id="aiBody">

                <div class="ai-msg bot">
                    SmartGuard AI online.
                    Ask me about fraud,
                    cybersecurity,
                    suspicious transactions,
                    or security advice.
                </div>

            </div>

            <div class="ai-typing" id="aiTyping">
                AI is analyzing...
            </div>

            <form
                class="ai-input-wrap"
                id="aiForm"
            >

                <input
                    id="aiInput"
                    type="text"
                    placeholder="Ask SmartGuard AI..."
                    autocomplete="off"
                />

                <button type="submit">
                    Send
                </button>

            </form>

        </div>
    `;

    document.body.appendChild(shell);

    const fab =
        document.getElementById("aiFab");

    const win =
        document.getElementById("aiWindow");

    const close =
        document.getElementById("aiClose");

    const form =
        document.getElementById("aiForm");

    const input =
        document.getElementById("aiInput");

    const body =
        document.getElementById("aiBody");

    const typing =
        document.getElementById("aiTyping");

    fab.addEventListener("click", () => {
        win.classList.toggle("open");
    });

    close.addEventListener("click", () => {
        win.classList.remove("open");
    });

    form.addEventListener("submit", async (e) => {

        e.preventDefault();

        const text =
            input.value.trim();

        if (!text) return;

        appendMessage(
            body,
            text,
            "user"
        );

        input.value = "";

        typing.classList.add("show");

        try {

            const res = await fetch(
                "/ai/chat",
                {
                    method: "POST",

                    headers: {
                        "Content-Type":
                            "application/json"
                    },

                    body: JSON.stringify({
                        message: text
                    }),
                }
            );

            const data = await res.json();

            if (!res.ok) {

                throw new Error(
                    data.error ||
                    "AI request failed"
                );
            }

            appendMessage(
                body,

                `${data.reply}

Risk: ${data.risk_percent}% | Level: ${data.alert_level}`,

                "bot"
            );

        } catch (err) {

            appendMessage(
                body,
                "Assistant unavailable right now.",
                "bot"
            );

        } finally {

            typing.classList.remove("show");
        }
    });
}


function appendMessage(
    container,
    text,
    role
) {

    const msg =
        document.createElement("div");

    msg.className = `ai-msg ${role}`;

    msg.textContent = text;

    container.appendChild(msg);

    container.scrollTop =
        container.scrollHeight;
}


function initFraudMap() {

    const mapContainer =
        document.getElementById("fraudMap");

    if (!mapContainer) return;

    if (typeof L === "undefined") return;

    const map = L.map("fraudMap")
        .setView([31.7917, -7.0926], 6);

    L.tileLayer(
        "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",
        {
            maxZoom: 18,
        }
    ).addTo(map);

    const suspiciousLocations = [

        {
            city: "Casablanca",
            coords: [33.5731, -7.5898],
            risk: "High Risk"
        },

        {
            city: "Rabat",
            coords: [34.0209, -6.8416],
            risk: "Medium Risk"
        },

        {
            city: "Marrakech",
            coords: [31.6295, -7.9811],
            risk: "High Risk"
        },

        {
            city: "Fes",
            coords: [34.0181, -5.0078],
            risk: "Low Risk"
        },

        {
            city: "Tangier",
            coords: [35.7595, -5.8340],
            risk: "Medium Risk"
        },

    ];

    suspiciousLocations.forEach((item) => {

        L.marker(item.coords)
            .addTo(map)
            .bindPopup(`
                <b>${item.city}</b><br>
                Threat Level:
                ${item.risk}
            `);
    });
}