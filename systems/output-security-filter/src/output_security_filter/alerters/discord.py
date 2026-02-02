"""Discord alerter for sending notifications via Discord."""

from typing import Optional

import aiohttp

from output_security_filter.models import FilterResult, FilterAction
from output_security_filter.alerters.base import BaseAlerter


class DiscordAlerter(BaseAlerter):
    """Alerter that sends notifications via Discord webhook or bot API."""

    def __init__(
        self,
        enabled: bool = True,
        webhook_url: Optional[str] = None,
        bot_token: Optional[str] = None,
        channel_id: Optional[str] = None,
        user_id: Optional[str] = None,
        rate_limit_seconds: int = 60
    ) -> None:
        super().__init__("discord", enabled)
        self.webhook_url = webhook_url
        self.bot_token = bot_token
        self.channel_id = channel_id
        self.user_id = user_id  # For DM
        self.rate_limit_seconds = rate_limit_seconds
        self._last_alert_time: Optional[float] = None

    def _should_rate_limit(self) -> bool:
        """Check if we should rate limit this alert."""
        import time

        if self._last_alert_time is None:
            return False

        elapsed = time.time() - self._last_alert_time
        return elapsed < self.rate_limit_seconds

    def _build_embed(self, result: FilterResult) -> dict:
        """Build a Discord embed for the alert."""
        # Determine color based on action
        if result.action == FilterAction.BLOCK:
            color = 0xFF0000  # Red
            title = "🛡️ Output Blocked"
        elif result.action == FilterAction.REDACT:
            color = 0xFFA500  # Orange
            title = "✏️ Output Redacted"
        else:
            color = 0x00FF00  # Green
            title = "✅ Output Passed"

        # Build description
        description = f"**Action:** {result.action.value.upper()}\n"
        description += f"**Detections:** {len(result.detections)}\n"
        description += f"**Processing Time:** {result.metadata.processing_time_ms:.2f}ms"

        embed = {
            "title": title,
            "description": description,
            "color": color,
            "timestamp": result.metadata.timestamp.isoformat(),
            "fields": []
        }

        # Add detection details (limit to first 5)
        for detection in result.detections[:5]:
            field_name = f"{detection.type} ({detection.severity})"
            field_value = f"Matched: `{detection.matched_text[:50]}...`"
            if len(detection.matched_text) <= 50:
                field_value = f"Matched: `{detection.matched_text}`"

            embed["fields"].append({
                "name": field_name,
                "value": field_value,
                "inline": False
            })

        # Add truncated notice if needed
        if len(result.detections) > 5:
            embed["fields"].append({
                "name": "...",
                "value": f"*and {len(result.detections) - 5} more detections*",
                "inline": False
            })

        return embed

    async def alert(self, result: FilterResult) -> None:
        """Send alert via Discord."""
        if not self.enabled:
            return

        # Skip alerts for PASS action unless configured otherwise
        if result.action == FilterAction.PASS:
            return

        # Rate limiting
        if self._should_rate_limit():
            return

        embed = self._build_embed(result)

        async with aiohttp.ClientSession() as session:
            if self.webhook_url:
                await self._send_webhook(session, embed)
            elif self.bot_token and self.channel_id:
                await self._send_bot_api(session, embed)
            else:
                raise ValueError("No Discord webhook URL or bot token configured")

        import time
        self._last_alert_time = time.time()

    async def _send_webhook(self, session: aiohttp.ClientSession, embed: dict) -> None:
        """Send alert via webhook."""
        payload = {
            "embeds": [embed]
        }

        async with session.post(
            self.webhook_url,
            json=payload,
            headers={"Content-Type": "application/json"}
        ) as response:
            if response.status not in (200, 204):
                text = await response.text()
                raise RuntimeError(f"Discord webhook failed: {response.status} - {text}")

    async def _send_bot_api(self, session: aiohttp.ClientSession, embed: dict) -> None:
        """Send alert via bot API."""
        if not self.channel_id:
            raise ValueError("Channel ID not configured for bot API")

        url = f"https://discord.com/api/v10/channels/{self.channel_id}/messages"
        payload = {
            "embeds": [embed]
        }

        async with session.post(
            url,
            json=payload,
            headers={
                "Authorization": f"Bot {self.bot_token}",
                "Content-Type": "application/json"
            }
        ) as response:
            if response.status not in (200, 201):
                text = await response.text()
                raise RuntimeError(f"Discord API failed: {response.status} - {text}")
