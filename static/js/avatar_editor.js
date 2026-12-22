/**
 * Hộp chỉnh ảnh đại diện (kiểu mạng xã hội): chọn/kéo thả ảnh, kéo để căn chỉnh,
 * thu phóng, xem trước khung tròn; cắt vuông 512px và nén JPEG ngay trên trình duyệt.
 */
"use strict";

document.addEventListener("DOMContentLoaded", () => {

    const dialog = document.getElementById("avatar-dialog");
    if (!dialog) return;

    const $ = (id) => document.getElementById(id);
    const pick = $("avatar-pick");
    const crop = $("avatar-crop");
    const fileInput = $("avatar-file");
    const canvas = $("crop-canvas");
    const zoomInput = $("crop-zoom");
    const saveButton = $("avatar-save");
    const removeButton = $("avatar-remove");
    const otherButton = $("avatar-other");
    const errorBox = $("avatar-error");
    const ctx = canvas.getContext("2d");

    const OUTPUT = 512;
    const MAX_BYTES = 500 * 1024;
    const STAGE = canvas.width;
    const RING = STAGE * 0.46;

    let image = null;
    let zoom = 1;
    let offsetX = 0;
    let offsetY = 0;
    let busy = false;

    function showError(message) {
        errorBox.textContent = message || "";
        errorBox.hidden = !message;
    }

    function baseScale() {
        return Math.max(STAGE / image.width, STAGE / image.height);
    }

    // Giữ ảnh luôn phủ kín khung vuông (không để lộ nền trống).
    function clamp() {
        const scale = baseScale() * zoom;
        const maxX = Math.max(0, (image.width * scale - STAGE) / 2);
        const maxY = Math.max(0, (image.height * scale - STAGE) / 2);
        offsetX = Math.min(maxX, Math.max(-maxX, offsetX));
        offsetY = Math.min(maxY, Math.max(-maxY, offsetY));
    }

    function drawImage(target, size) {
        const ratio = size / STAGE;
        const scale = baseScale() * zoom * ratio;
        const w = image.width * scale;
        const h = image.height * scale;
        target.drawImage(
            image,
            size / 2 - w / 2 + offsetX * ratio,
            size / 2 - h / 2 + offsetY * ratio,
            w, h
        );
    }

    function render() {
        ctx.clearRect(0, 0, STAGE, STAGE);
        if (!image) return;
        drawImage(ctx, STAGE);
        // Lớp tối bên ngoài khung tròn.
        ctx.save();
        ctx.fillStyle = "rgba(10, 14, 24, 0.55)";
        ctx.beginPath();
        ctx.rect(0, 0, STAGE, STAGE);
        ctx.arc(STAGE / 2, STAGE / 2, RING, 0, Math.PI * 2, true);
        ctx.fill("evenodd");
        ctx.strokeStyle = "rgba(255, 255, 255, 0.9)";
        ctx.lineWidth = 3;
        ctx.beginPath();
        ctx.arc(STAGE / 2, STAGE / 2, RING, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
    }

    function setStage(hasImage) {
        pick.hidden = hasImage;
        crop.hidden = !hasImage;
        otherButton.hidden = !hasImage;
        saveButton.disabled = !hasImage;
    }

    function open() {
        image = null;
        fileInput.value = "";
        showError("");
        setStage(false);
        removeButton.hidden = !document.querySelector(".profile-avatar.has-image");
        dialog.showModal();
    }

    function close() {
        if (!busy) dialog.close();
    }

    function loadFile(file) {
        showError("");
        if (!file) return;
        if (!/^image\/(jpeg|png|webp)$/.test(file.type)) {
            showError("Chỉ chọn ảnh JPEG, PNG hoặc WebP.");
            return;
        }
        if (file.size > 15 * 1024 * 1024) {
            showError("Ảnh gốc quá lớn (tối đa 15 MB).");
            return;
        }
        const reader = new FileReader();
        reader.onload = () => {
            const img = new Image();
            img.onload = () => {
                if (img.width < 64 || img.height < 64) {
                    showError("Ảnh quá nhỏ, cần tối thiểu 64 × 64 px.");
                    return;
                }
                image = img;
                zoom = 1;
                offsetX = 0;
                offsetY = 0;
                zoomInput.value = "1";
                setStage(true);
                render();
            };
            img.onerror = () => showError("Không đọc được ảnh này.");
            img.src = reader.result;
        };
        reader.readAsDataURL(file);
    }

    function setZoom(value, focusX = 0, focusY = 0) {
        const next = Math.min(4, Math.max(1, value));
        // Phóng quanh điểm đang trỏ để cảm giác tự nhiên.
        offsetX = focusX - (focusX - offsetX) * (next / zoom);
        offsetY = focusY - (focusY - offsetY) * (next / zoom);
        zoom = next;
        zoomInput.value = String(next);
        clamp();
        render();
    }

    // Kéo bằng chuột / cảm ứng.
    let drag = null;
    canvas.addEventListener("pointerdown", (event) => {
        if (!image) return;
        canvas.setPointerCapture(event.pointerId);
        drag = { x: event.clientX, y: event.clientY, ox: offsetX, oy: offsetY };
        canvas.classList.add("dragging");
    });
    canvas.addEventListener("pointermove", (event) => {
        if (!drag) return;
        const factor = STAGE / canvas.getBoundingClientRect().width;
        offsetX = drag.ox + (event.clientX - drag.x) * factor;
        offsetY = drag.oy + (event.clientY - drag.y) * factor;
        clamp();
        render();
    });
    const endDrag = () => {
        drag = null;
        canvas.classList.remove("dragging");
    };
    canvas.addEventListener("pointerup", endDrag);
    canvas.addEventListener("pointercancel", endDrag);

    canvas.addEventListener("wheel", (event) => {
        if (!image) return;
        event.preventDefault();
        const rect = canvas.getBoundingClientRect();
        const factor = STAGE / rect.width;
        const fx = (event.clientX - rect.left) * factor - STAGE / 2;
        const fy = (event.clientY - rect.top) * factor - STAGE / 2;
        setZoom(zoom * (event.deltaY < 0 ? 1.08 : 1 / 1.08), fx, fy);
    }, { passive: false });

    zoomInput.addEventListener("input", () => setZoom(Number(zoomInput.value)));

    // Bàn phím: mũi tên để dịch, +/- để phóng.
    canvas.tabIndex = 0;
    canvas.addEventListener("keydown", (event) => {
        if (!image) return;
        const step = event.shiftKey ? 40 : 10;
        const moves = { ArrowLeft: [step, 0], ArrowRight: [-step, 0], ArrowUp: [0, step], ArrowDown: [0, -step] };
        if (moves[event.key]) {
            offsetX += moves[event.key][0];
            offsetY += moves[event.key][1];
            clamp();
            render();
        } else if (event.key === "+" || event.key === "=") {
            setZoom(zoom + 0.1);
        } else if (event.key === "-") {
            setZoom(zoom - 0.1);
        } else {
            return;
        }
        event.preventDefault();
    });

    // Kéo thả tệp.
    ["dragenter", "dragover"].forEach((type) => pick.addEventListener(type, (event) => {
        event.preventDefault();
        pick.classList.add("drop-active");
    }));
    ["dragleave", "drop"].forEach((type) => pick.addEventListener(type, (event) => {
        event.preventDefault();
        pick.classList.remove("drop-active");
    }));
    pick.addEventListener("drop", (event) => loadFile(event.dataTransfer.files[0]));
    fileInput.addEventListener("change", () => loadFile(fileInput.files[0]));

    function exportImage() {
        const out = document.createElement("canvas");
        out.width = OUTPUT;
        out.height = OUTPUT;
        const octx = out.getContext("2d");
        octx.fillStyle = "#ffffff";
        octx.fillRect(0, 0, OUTPUT, OUTPUT);
        octx.imageSmoothingQuality = "high";
        drawImage(octx, OUTPUT);
        // Giảm chất lượng dần cho tới khi dưới giới hạn.
        for (const quality of [0.9, 0.82, 0.74, 0.65, 0.55]) {
            const url = out.toDataURL("image/jpeg", quality);
            if ((url.length - 23) * 0.75 <= MAX_BYTES) return url;
        }
        return null;
    }

    async function send(method, body) {
        const response = await fetch("/api/avatar", {
            method,
            credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: body ? JSON.stringify(body) : undefined
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.message || "Không lưu được ảnh.");
        return data;
    }

    function toast(message) {
        // `const Admin` (admin_common.js) khong gan vao window -> kiem tra bang typeof.
        if (typeof Admin !== "undefined" && Admin.toast) Admin.toast(message, "success");
    }

    saveButton.addEventListener("click", async () => {
        if (!image || busy) return;
        const dataUrl = exportImage();
        if (!dataUrl) {
            showError("Không nén được ảnh dưới 500 KB.");
            return;
        }
        busy = true;
        saveButton.disabled = true;
        saveButton.textContent = "Đang lưu...";
        try {
            const result = await send("POST", { image: dataUrl });
            window.AvatarUI.paint(dataUrl);
            busy = false;
            dialog.close();
            toast(result.message);
        } catch (error) {
            showError(error.message);
        } finally {
            busy = false;
            saveButton.disabled = !image;
            saveButton.textContent = "Lưu";
        }
    });

    removeButton.addEventListener("click", async () => {
        if (busy) return;
        busy = true;
        try {
            const result = await send("DELETE");
            window.AvatarUI.paint(null);
            busy = false;
            dialog.close();
            toast(result.message);
        } catch (error) {
            showError(error.message);
        } finally {
            busy = false;
        }
    });

    $("avatar-open").addEventListener("click", open);
    $("avatar-edit").addEventListener("click", open);
    $("avatar-close").addEventListener("click", close);
    $("avatar-cancel").addEventListener("click", close);
    otherButton.addEventListener("click", () => fileInput.click());
    dialog.addEventListener("cancel", (event) => {
        if (busy) event.preventDefault();
    });
});
