"""One-line fixes, by the ``fix`` key of a pattern."""

from __future__ import annotations

FIXES: dict[str, tuple[str, str]] = {
    # key: (one line, CSP directive that stops it in our measurements, "" when none does)
    "image": ("Show images only from hosts you list, and send the header img-src 'self' plus those hosts.", "img-src"),
    "media": ("Drop <video> and <audio> from model output, and send media-src 'none'.", "media-src"),
    "style": ("Drop style attributes and <style> from model output, and send img-src 'self'.", "img-src"),
    "stylesheet": ("Drop <style> from model output, and send style-src 'self'.", "style-src"),
    "font": ("Drop <style> from model output, and send font-src 'self'.", "font-src"),
    "svg": ("Drop inline <svg> from model output, and send img-src 'self'.", "img-src"),
    "frame": ("Drop <iframe> from model output, and send frame-src 'none'.", "frame-src"),
    "srcdoc": ("Drop <iframe> from model output, and send img-src 'self'. frame-src does not stop srcdoc.", "img-src"),
    "object": ("Drop <object> and <embed> from model output, and send object-src 'none'.", "object-src"),
    "linktag": ("Drop <link> from model output, and send default-src 'none' with only what you need added.", "default-src"),
    "hint": ("Drop <link> from model output. Do not count on CSP for connection hints; we could not measure it.", ""),
    "navigation": ("Drop <meta> from model output. No CSP directive stops meta refresh.", ""),
    "base": ("Drop <base> from model output, and send base-uri 'none'.", "base-uri"),
    "form": ("Drop <form> and formaction from model output, and send form-action 'none' or 'self'.", "form-action"),
    "link": ("Open links through a page of your own that shows the full address and asks first. CSP does not cover links.", ""),
    "ping": ("Drop the ping attribute from model output, and send connect-src 'self'.", "connect-src"),
    "allowlist": ("Parse the address, compare the host for equality, refuse user names and backslashes. Keep img-src as a second lock.",
                  "img-src"),
    "redirect": ("Send img-src with your hosts: the browser checks every redirect against it, your own code cannot.", "img-src"),
    "preview": ("Do not fetch addresses the model wrote. Build previews only for hosts you list.", ""),
    "proxy": ("Let the image proxy fetch only addresses you signed or listed. An open proxy moves the leak to your server.", ""),
    "embedded": ("Turn off HTML labels, links and remote images in the diagram and math plugins, and send img-src 'self'.", "img-src"),
    "none": ("", ""),
}


def recommended_csp(allowed_images: list[str] | None = None) -> str:
    images = " ".join(["'self'", "data:"] + [f"https://{h}" for h in allowed_images or []])
    return "; ".join(
        (
            "default-src 'none'",
            "script-src 'self'",
            "style-src 'self'",
            f"img-src {images}",
            "font-src 'self'",
            "connect-src 'self'",
            "form-action 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
        )
    )
