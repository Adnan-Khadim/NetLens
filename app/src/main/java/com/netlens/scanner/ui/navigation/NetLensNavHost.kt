package com.netlens.scanner.ui.navigation

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavType
import androidx.navigation.compose.*
import androidx.navigation.navArgument
import com.netlens.scanner.ui.dashboard.DashboardScreen
import com.netlens.scanner.ui.dashboard.DashboardViewModel
import com.netlens.scanner.ui.devices.DeviceDetailScreen
import com.netlens.scanner.ui.devices.DevicesScreen
import com.netlens.scanner.ui.devices.ScanDiffScreen
import com.netlens.scanner.ui.health.NetworkHealthScreen
import com.netlens.scanner.ui.health.NetworkHealthViewModel
import com.netlens.scanner.ui.profiles.NetworkProfilesScreen
import com.netlens.scanner.ui.security.SecurityCenterScreen
import com.netlens.scanner.ui.settings.SettingsScreen
import com.netlens.scanner.ui.settings.SettingsViewModel
import com.netlens.scanner.ui.theme.LocalNetLensPalette
import com.netlens.scanner.ui.tools.*
import com.netlens.scanner.ui.topology.TopologyScreen

private data class TopTab(val route: String, val label: String, val icon: ImageVector)

private val BottomTabs = listOf(
    TopTab("dashboard", "Dashboard", Icons.Outlined.GridView),
    TopTab("devices", "Devices", Icons.Outlined.Devices),
    TopTab("topology", "Topology", Icons.Outlined.Hub),
    TopTab("tools", "Tools", Icons.Outlined.Build)
)

@Composable
fun NetLensRoot(
    dashboardViewModel: DashboardViewModel = hiltViewModel(),
    toolsViewModel: ToolsViewModel = hiltViewModel(),
    settingsViewModel: SettingsViewModel = hiltViewModel()
) {
    val navController = rememberNavController()
    val palette = LocalNetLensPalette.current
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route
    val showBottomBar = BottomTabs.any { it.route == currentRoute }

    Scaffold(
        containerColor = palette.background,
        bottomBar = {
            if (showBottomBar) {
                NavigationBar(
                    containerColor = palette.surfaceCard,
                    tonalElevation = 0.dp
                ) {
                    BottomTabs.forEach { tab ->
                        val selected = currentRoute == tab.route
                        NavigationBarItem(
                            selected = selected,
                            onClick = {
                                if (!selected) {
                                    navController.navigate(tab.route) {
                                        popUpTo("dashboard") { saveState = true }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                }
                            },
                            icon = { Icon(tab.icon, contentDescription = tab.label) },
                            label = { Text(tab.label) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = palette.textPrimary,
                                selectedTextColor = palette.textPrimary,
                                indicatorColor = palette.sageContainer,
                                unselectedIconColor = palette.textSecondary,
                                unselectedTextColor = palette.textSecondary
                            )
                        )
                    }
                }
            }
        }
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = "dashboard",
            modifier = Modifier.padding(innerPadding)
        ) {
            composable("dashboard") {
                DashboardScreen(
                    viewModel = dashboardViewModel,
                    onOpenSettings = { navController.navigate("settings") },
                    onOpenDevice = { id -> navController.navigate("device/$id") },
                    onSeeAllDevices = { navController.navigate("devices") },
                    onOpenHealth = { navController.navigate("health") },
                    onOpenSecurity = { navController.navigate("security") },
                    onOpenProfiles = { navController.navigate("profiles") }
                )
            }
            composable("health") {
                val healthViewModel: NetworkHealthViewModel = hiltViewModel()
                NetworkHealthScreen(
                    viewModel = healthViewModel,
                    onBack = { navController.popBackStack() }
                )
            }
            composable("security") {
                SecurityCenterScreen(
                    viewModel = dashboardViewModel,
                    onOpenDevice = { id -> navController.navigate("device/$id") },
                    onBack = { navController.popBackStack() }
                )
            }
            composable("profiles") {
                NetworkProfilesScreen(
                    viewModel = dashboardViewModel,
                    onBack = { navController.popBackStack() }
                )
            }
            composable("devices") {
                DevicesScreen(
                    viewModel = dashboardViewModel,
                    onOpenDevice = { id -> navController.navigate("device/$id") },
                    onOpenDiff = { navController.navigate("diff") }
                )
            }
            composable(
                route = "device/{deviceId}",
                arguments = listOf(navArgument("deviceId") { type = NavType.LongType })
            ) { entry ->
                val id = entry.arguments?.getLong("deviceId") ?: 0L
                DeviceDetailScreen(
                    deviceId = id,
                    viewModel = dashboardViewModel,
                    onPingHost = { ip ->
                        toolsViewModel.startPing(ip)
                        navController.navigate("tool_ping")
                    },
                    onSendWol = { mac ->
                        toolsViewModel.sendWol(mac, "255.255.255.255")
                        navController.navigate("tool_wol")
                    },
                    onBack = { navController.popBackStack() }
                )
            }
            composable("diff") {
                ScanDiffScreen(viewModel = dashboardViewModel, onBack = { navController.popBackStack() })
            }
            composable("topology") {
                TopologyScreen(
                    viewModel = dashboardViewModel,
                    onOpenDevice = { id -> navController.navigate("device/$id") }
                )
            }
            composable("tools") {
                val net by dashboardViewModel.networkContext.collectAsStateWithLifecycle()
                ToolsGridScreen(
                    networkName = net.ssid,
                    onOpenTool = { route -> navController.navigate(route) }
                )
            }
            composable("tool_speedtest") { SpeedTestScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_nmap") { NmapRunnerScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_ping") { PingToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_traceroute") { TracerouteToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_dns") { DnsWhoisToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_wifi") { WifiAnalyzerToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_wol") { WolToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_http") { HttpSslToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_subnet") { SubnetCalcToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_oui") { OuiLookupToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_tcp") { TcpTesterToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_dns_bench") { DnsBenchmarkToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_public_ip") { PublicIpToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_interfaces") { InterfacesArpToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("tool_services") { ServiceBrowserToolScreen(toolsViewModel) { navController.popBackStack() } }
            composable("settings") {
                SettingsScreen(viewModel = settingsViewModel, onBack = { navController.popBackStack() })
            }
        }
    }
}
