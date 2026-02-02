"""Approval workflow with Discord DM integration."""

import asyncio
import time
from datetime import datetime
from typing import Optional, Dict, Any, Callable
import aiohttp

from action_approval_system.models import (
    Action, RiskAssessment, ApprovalRequest, ApprovalResult, Decision
)


class ApprovalWorkflow:
    """Manages approval requests via Discord DM."""

    def __init__(
        self,
        discord_user_id: str,
        bot_token: Optional[str] = None,
        webhook_url: Optional[str] = None,
        default_timeout: int = 300
    ) -> None:
        self.discord_user_id = discord_user_id
        self.bot_token = bot_token
        self.webhook_url = webhook_url
        self.default_timeout = default_timeout
        self._pending_requests: Dict[str, ApprovalRequest] = {}
        self._request_callbacks: Dict[str, Callable] = {}

    async def request_approval(
        self,
        action: Action,
        risk_assessment: RiskAssessment,
        timeout_seconds: Optional[int] = None
    ) -> ApprovalResult:
        """Request approval for an action."""
        timeout = timeout_seconds or self.default_timeout

        # Create request
        request = ApprovalRequest(
            request_id=action.action_id,
            action=action,
            risk_assessment=risk_assessment,
            timeout_seconds=timeout
        )

        # Send Discord notification
        await self._send_discord_request(request)

        # Wait for response
        result = await self._wait_for_response(request)

        return result

    async def _send_discord_request(self, request: ApprovalRequest) -> None:
        """Send approval request via Discord."""
        embed = self._build_request_embed(request)

        if self.webhook_url:
            await self._send_webhook(embed)
        elif self.bot_token:
            await self._send_dm(embed)
        else:
            # No Discord configured - log and continue
            pass

    def _build_request_embed(self, request: ApprovalRequest) -> Dict[str, Any]:
        """Build Discord embed for approval request."""
        risk = request.risk_assessment

        # Color based on risk
        colors = {
            "low": 0x00FF00,
            "medium": 0xFFFF00,
            "high": 0xFFA500,
            "critical": 0xFF0000
        }

        description = f"**Tool:** `{request.action.tool}`\n"
        description += f"**Risk Level:** {risk.level.value.upper()}\n"
        description += f"**Risk Score:** {risk.score}\n\n"
        description += "**Reasons:**\n"
        for reason in risk.reasons[:5]:  # Limit to 5 reasons
            description += f"• {reason}\n"

        # Add parameters (sanitized)
        params = request.action.parameters
        if params:
            description += "\n**Parameters:**\n"
            for key, value in params.items():
                # Truncate long values
                val_str = str(value)[:100]
                if len(str(value)) > 100:
                    val_str += "..."
                description += f"• {key}: `{val_str}`\n"

        embed = {
            "title": f"🛡️ Approval Required - {request.request_id[:8]}",
            "description": description,
            "color": colors.get(risk.level.value, 0x808080),
            "timestamp": datetime.now().isoformat(),
            "footer": {
                "text": f"Timeout: {request.timeout_seconds}s | Reply APPROVE or DENY"
            }
        }

        return embed

    async def _send_webhook(self, embed: Dict[str, Any]) -> None:
        """Send via webhook."""
        if not self.webhook_url:
            return

        payload = {"embeds": [embed]}

        async with aiohttp.ClientSession() as session:
            async with session.post(
                self.webhook_url,
                json=payload,
                headers={"Content-Type": "application/json"}
            ) as response:
                if response.status not in (200, 204):
                    text = await response.text()
                    raise RuntimeError(f"Webhook failed: {response.status} - {text}")

    async def _send_dm(self, embed: Dict[str, Any]) -> None:
        """Send via bot DM."""
        if not self.bot_token:
            return

        # First, create DM channel
        async with aiohttp.ClientSession() as session:
            # Create DM
            dm_url = "https://discord.com/api/v10/users/@me/channels"
            async with session.post(
                dm_url,
                json={"recipient_id": self.discord_user_id},
                headers={
                    "Authorization": f"Bot {self.bot_token}",
                    "Content-Type": "application/json"
                }
            ) as response:
                if response.status != 200:
                    text = await response.text()
                    raise RuntimeError(f"DM channel failed: {response.status} - {text}")
                data = await response.json()
                channel_id = data["id"]

            # Send message
            msg_url = f"https://discord.com/api/v10/channels/{channel_id}/messages"
            async with session.post(
                msg_url,
                json={"embeds": [embed]},
                headers={
                    "Authorization": f"Bot {self.bot_token}",
                    "Content-Type": "application/json"
                }
            ) as response:
                if response.status not in (200, 201):
                    text = await response.text()
                    raise RuntimeError(f"DM send failed: {response.status} - {text}")

    async def _wait_for_response(self, request: ApprovalRequest) -> ApprovalResult:
        """Wait for user response with timeout."""
        start_time = time.time()
        timeout = request.timeout_seconds

        # Store pending request
        self._pending_requests[request.request_id] = request

        # Create future for response
        loop = asyncio.get_event_loop()
        future = loop.create_future()
        self._request_callbacks[request.request_id] = future

        try:
            # Wait with timeout
            await asyncio.wait_for(future, timeout=timeout)
            decision = future.result()
        except asyncio.TimeoutError:
            decision = Decision.TIMEOUT

        # Cleanup
        del self._pending_requests[request.request_id]
        del self._request_callbacks[request.request_id]

        return ApprovalResult(
            action=request.action,
            decision=decision,
            decided_at=datetime.now(),
            reason="User decision" if decision in (Decision.APPROVED, Decision.DENIED) else "Timeout"
        )

    def handle_response(self, request_id: str, decision: Decision) -> bool:
        """Handle incoming approval response."""
        if request_id not in self._request_callbacks:
            return False

        future = self._request_callbacks[request_id]
        if not future.done():
            future.set_result(decision)
            return True
        return False

    def get_pending_requests(self) -> Dict[str, ApprovalRequest]:
        """Get all pending approval requests."""
        return self._pending_requests.copy()

    def approve(self, request_id: str, approved_by: Optional[str] = None) -> bool:
        """Approve a pending request."""
        return self.handle_response(request_id, Decision.APPROVED)

    def deny(self, request_id: str) -> bool:
        """Deny a pending request."""
        return self.handle_response(request_id, Decision.DENIED)
