#!/usr/bin/env python3
"""
MCP Server for OpenClaw Security Systems
Exposes the 6 security systems as MCP tools for agent consumption
"""

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

# Add system paths
sys.path.insert(0, str(Path(__file__).parent / "systems" / "input-sanitization-pipeline" / "src"))
sys.path.insert(0, str(Path(__file__).parent / "systems" / "content-guardrails-service" / "src"))
sys.path.insert(0, str(Path(__file__).parent / "systems" / "output-security-filter" / "src"))
sys.path.insert(0, str(Path(__file__).parent / "systems" / "action-approval-system" / "src"))
sys.path.insert(0, str(Path(__file__).parent / "systems" / "memory-integrity-system" / "src"))
sys.path.insert(0, str(Path(__file__).parent / "systems" / "behavioral-monitoring-system" / "src"))

from mcp.server.models import InitializationOptions
from mcp.server import NotificationOptions, Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    Resource,
    Tool,
    TextContent,
    ImageContent,
    EmbeddedResource,
    LoggingLevel
)

# Import security systems (with graceful fallback)
try:
    from input_sanitization_pipeline import InputSanitizationPipeline
    INPUT_SANITIZATION_AVAILABLE = True
except ImportError:
    INPUT_SANITIZATION_AVAILABLE = False

try:
    from content_guardrails_service import GuardrailsService
    GUARDRAILS_AVAILABLE = True
except ImportError:
    GUARDRAILS_AVAILABLE = False

try:
    from output_security_filter import OutputSecurityFilter
    OUTPUT_FILTER_AVAILABLE = True
except ImportError:
    OUTPUT_FILTER_AVAILABLE = False

try:
    from action_approval_system import ActionApprovalSystem
    ACTION_APPROVAL_AVAILABLE = True
except ImportError:
    ACTION_APPROVAL_AVAILABLE = False

try:
    from memory_integrity_system import MemoryIntegritySystem
    MEMORY_INTEGRITY_AVAILABLE = True
except ImportError:
    MEMORY_INTEGRITY_AVAILABLE = False

try:
    from behavioral_monitoring_system import BehavioralMonitor
    BEHAVIORAL_MONITOR_AVAILABLE = True
except ImportError:
    BEHAVIORAL_MONITOR_AVAILABLE = False


class SecurityMCPServer:
    def __init__(self):
        self.server = Server("openclaw-security")
        self._init_systems()
        self._setup_handlers()
    
    def _init_systems(self):
        """Initialize security system instances"""
        self.systems = {}
        
        if INPUT_SANITIZATION_AVAILABLE:
            self.systems['input_sanitization'] = InputSanitizationPipeline()
        
        if GUARDRAILS_AVAILABLE:
            self.systems['guardrails'] = GuardrailsService()
        
        if OUTPUT_FILTER_AVAILABLE:
            self.systems['output_filter'] = OutputSecurityFilter()
        
        if ACTION_APPROVAL_AVAILABLE:
            self.systems['action_approval'] = ActionApprovalSystem()
        
        if MEMORY_INTEGRITY_AVAILABLE:
            self.systems['memory_integrity'] = MemoryIntegritySystem(
                workspace_path="/workspace/openclaw"
            )
        
        if BEHAVIORAL_MONITOR_AVAILABLE:
            self.systems['behavioral_monitor'] = BehavioralMonitor()
    
    def _setup_handlers(self):
        """Set up MCP handlers"""
        
        @self.server.list_resources()
        async def handle_list_resources() -> list[Resource]:
            """List available security documentation resources"""
            return [
                Resource(
                    uri="security://design-doc",
                    name="OpenClaw Filter Integration Design",
                    mimeType="text/markdown",
                    description="Technical specification for implementing security filters"
                ),
                Resource(
                    uri="security://risk-assessment",
                    name="Security Risk Assessment",
                    mimeType="text/markdown",
                    description="Threat modeling and attack scenarios"
                )
            ]
        
        @self.server.read_resource()
        async def handle_read_resource(uri: str) -> str:
            """Read security documentation"""
            if uri == "security://design-doc":
                doc_path = Path(__file__).parent / "OPENCLAW-FILTER-INTEGRATION-DESIGN.md"
                return doc_path.read_text() if doc_path.exists() else "Design doc not found"
            elif uri == "security://risk-assessment":
                doc_path = Path(__file__).parent / "moltbook-security-risk-assessment.md"
                return doc_path.read_text() if doc_path.exists() else "Risk assessment not found"
            raise ValueError(f"Unknown resource: {uri}")
        
        @self.server.list_tools()
        async def handle_list_tools() -> list[Tool]:
            """List available security tools"""
            tools = []
            
            if INPUT_SANITIZATION_AVAILABLE:
                tools.append(Tool(
                    name="sanitize_input",
                    description="Sanitize user input - detect and neutralize prompt injection, encoding attacks",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "input": {"type": "string", "description": "Input text to sanitize"},
                            "max_depth": {"type": "integer", "description": "Max recursion depth for decoding", "default": 3}
                        },
                        "required": ["input"]
                    }
                ))
            
            if GUARDRAILS_AVAILABLE:
                tools.append(Tool(
                    name="check_content_guardrails",
                    description="Check content against guardrails - PII detection, policy rules",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "content": {"type": "string", "description": "Content to check"},
                            "direction": {"type": "string", "enum": ["input", "output"], "description": "Input or output content"}
                        },
                        "required": ["content", "direction"]
                    }
                ))
            
            if OUTPUT_FILTER_AVAILABLE:
                tools.append(Tool(
                    name="scan_output",
                    description="Scan model output for sensitive information before sending to users",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "output": {"type": "string", "description": "Model output to scan"},
                            "destination": {"type": "string", "enum": ["user", "tool", "memory"], "description": "Where output is going"}
                        },
                        "required": ["output", "destination"]
                    }
                ))
            
            if ACTION_APPROVAL_AVAILABLE:
                tools.append(Tool(
                    name="validate_action",
                    description="Validate if a tool action should be allowed - risk classification and approval",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "tool": {"type": "string", "description": "Tool name (exec, write, message, etc.)"},
                            "parameters": {"type": "object", "description": "Tool parameters"},
                            "session_id": {"type": "string", "description": "Session identifier"}
                        },
                        "required": ["tool", "parameters"]
                    }
                ))
            
            if MEMORY_INTEGRITY_AVAILABLE:
                tools.append(Tool(
                    name="verify_memory",
                    description="Verify integrity of memory files - check for tampering",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string", "description": "Path to memory file"},
                            "operation": {"type": "string", "enum": ["read", "write"], "description": "Operation being performed"}
                        },
                        "required": ["file_path", "operation"]
                    }
                ))
            
            if BEHAVIORAL_MONITOR_AVAILABLE:
                tools.append(Tool(
                    name="check_behavior",
                    description="Check if action is anomalous - behavioral monitoring",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "tool": {"type": "string", "description": "Tool being used"},
                            "parameters": {"type": "object", "description": "Tool parameters"}
                        },
                        "required": ["tool"]
                    }
                ))
            
            # Meta tools
            tools.append(Tool(
                name="get_system_status",
                description="Get status of all security systems",
                inputSchema={
                    "type": "object",
                    "properties": {}
                }
            ))
            
            return tools
        
        @self.server.call_tool()
        async def handle_call_tool(name: str, arguments: dict) -> list[TextContent]:
            """Handle tool calls"""
            
            if name == "sanitize_input" and INPUT_SANITIZATION_AVAILABLE:
                result = self.systems['input_sanitization'].process(
                    arguments['input'],
                    max_depth=arguments.get('max_depth', 3)
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]
            
            elif name == "check_content_guardrails" and GUARDRAILS_AVAILABLE:
                if arguments['direction'] == 'input':
                    result = self.systems['guardrails'].check_input(arguments['content'])
                else:
                    result = self.systems['guardrails'].check_output(arguments['content'])
                return [TextContent(type="text", text=json.dumps(result, indent=2))]
            
            elif name == "scan_output" and OUTPUT_FILTER_AVAILABLE:
                result = self.systems['output_filter'].scan(
                    arguments['output'],
                    destination=arguments['destination']
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]
            
            elif name == "validate_action" and ACTION_APPROVAL_AVAILABLE:
                result = self.systems['action_approval'].validate(
                    tool=arguments['tool'],
                    parameters=arguments.get('parameters', {}),
                    session_id=arguments.get('session_id', 'default')
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]
            
            elif name == "verify_memory" and MEMORY_INTEGRITY_AVAILABLE:
                if arguments['operation'] == 'read':
                    result = self.systems['memory_integrity'].verify_read(arguments['file_path'])
                else:
                    result = self.systems['memory_integrity'].verify_write(
                        arguments['file_path'],
                        content=arguments.get('content', '')
                    )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]
            
            elif name == "check_behavior" and BEHAVIORAL_MONITOR_AVAILABLE:
                result = self.systems['behavioral_monitor'].monitor(
                    tool=arguments['tool'],
                    **arguments.get('parameters', {})
                )
                return [TextContent(type="text", text=json.dumps(result, indent=2))]
            
            elif name == "get_system_status":
                status = {
                    "systems": {
                        "input_sanitization": INPUT_SANITIZATION_AVAILABLE,
                        "content_guardrails": GUARDRAILS_AVAILABLE,
                        "output_filter": OUTPUT_FILTER_AVAILABLE,
                        "action_approval": ACTION_APPROVAL_AVAILABLE,
                        "memory_integrity": MEMORY_INTEGRITY_AVAILABLE,
                        "behavioral_monitor": BEHAVIORAL_MONITOR_AVAILABLE
                    },
                    "total_available": sum([
                        INPUT_SANITIZATION_AVAILABLE,
                        GUARDRAILS_AVAILABLE,
                        OUTPUT_FILTER_AVAILABLE,
                        ACTION_APPROVAL_AVAILABLE,
                        MEMORY_INTEGRITY_AVAILABLE,
                        BEHAVIORAL_MONITOR_AVAILABLE
                    ])
                }
                return [TextContent(type="text", text=json.dumps(status, indent=2))]
            
            else:
                return [TextContent(type="text", text=f"Tool {name} not available or system not installed")]
    
    async def run(self):
        """Run the MCP server"""
        async with stdio_server() as (read_stream, write_stream):
            await self.server.run(
                read_stream,
                write_stream,
                InitializationOptions(
                    server_name="openclaw-security",
                    server_version="0.1.0",
                    capabilities=self.server.get_capabilities()
                )
            )


if __name__ == "__main__":
    server = SecurityMCPServer()
    asyncio.run(server.run())
