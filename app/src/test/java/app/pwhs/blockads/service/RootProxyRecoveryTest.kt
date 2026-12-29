package app.pwhs.blockads.service

import android.app.Application
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import app.pwhs.blockads.data.dao.DnsLogDao
import app.pwhs.blockads.data.dao.FirewallRuleDao
import app.pwhs.blockads.data.datastore.AppPreferences
import app.pwhs.blockads.data.entities.DnsProtocol
import app.pwhs.blockads.data.repository.FilterListRepository
import app.pwhs.blockads.service.vpn.UpstreamDnsResolver
import app.pwhs.blockads.testutil.FakeRootShell
import app.pwhs.blockads.testutil.FakeRootShell.FakeResult
import app.pwhs.blockads.testutil.ServiceStateHack
import app.pwhs.blockads.testutil.ShadowGoSeq
import app.pwhs.blockads.testutil.awaitTrue
import app.pwhs.blockads.utils.AppNameResolver
import app.pwhs.blockads.utils.LibsuRootShell
import com.topjohnwu.superuser.Shell
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import io.mockk.mockkObject
import io.mockk.mockkStatic
import io.mockk.unmockkAll
import io.mockk.verify
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flowOf
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.koin.core.context.startKoin
import org.koin.core.context.stopKoin
import org.koin.dsl.module
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import tunnel.Engine
import tunnel.Tunnel
import java.util.concurrent.atomic.AtomicInteger

@RunWith(RobolectricTestRunner::class)
@Config(shadows = [ShadowGoSeq::class], instrumentedPackages = ["go", "tunnel"])
class RootProxyRecoveryTest {

    private val app: Application = ApplicationProvider.getApplicationContext()
    private val engine: Engine = mockk(relaxed = true)
    private val natCheckCount = AtomicInteger(0)
    private var failFirstNatCheck = false

    private val shell = FakeRootShell(respond = { cmd ->
        when {
            cmd.startsWith("iptables -w -t nat -L OUTPUT") -> {
                val n = natCheckCount.incrementAndGet()
                if (failFirstNatCheck && n == 1) FakeResult(out = emptyList())
                else FakeResult(out = listOf("BLOCKADS_DNS"))
            }
            cmd.startsWith("iptables -w -t filter -L OUTPUT") -> FakeResult(out = listOf("BLOCKADS_FIREWALL"))
            cmd.startsWith("ip6tables -w -t filter -L OUTPUT") -> FakeResult(out = listOf("BLOCKADS_FIREWALL"))
            else -> FakeResult()
        }
    })

    private val prefs: AppPreferences = mockk(relaxed = true) {
        every { recordDnsLogs } returns emptyFlow()
        every { whitelistedApps } returns emptyFlow()
        every { dnsProtocol } returns flowOf(DnsProtocol.PLAIN)
        every { upstreamDns } returns flowOf("1.1.1.1")
        every { fallbackDns } returns flowOf("9.9.9.9")
        every { dohUrl } returns flowOf("")
        every { odohRelayUrl } returns flowOf("")
        every { safeSearchEnabled } returns flowOf(false)
        every { youtubeRestrictedMode } returns flowOf(false)
        every { dnsResponseType } returns flowOf("NXDOMAIN")
        every { dnsProviderId } returns flowOf("cloudflare")
        every { preferredIPType } returns flowOf(AppPreferences.PREFERRED_IP_AUTO)
        every { splitDnsZones } returns flowOf("")
        every { blockWebRtcLeak } returns flowOf(false)
        every { rootOutboundProxyEnabled } returns flowOf(false)
        every { blockDohBypass } returns flowOf(false)
        every { useSystemDnsOnTrustedEnabled } returns flowOf(false)
        every { trustedSsids } returns flowOf(emptySet())
        every { appLanguage } returns flowOf("en")
        every { firewallEnabled } returns flowOf(false)
        every { httpsFilteringEnabled } returns flowOf(false)
        coEvery { getWhitelistedAppsSnapshot() } returns emptySet()
        coEvery { getBlockDohBypassSnapshot() } returns false
        coEvery { getBlockWebRtcLeakSnapshot() } returns false
        coEvery { getRootOutboundProxyEnabledSnapshot() } returns false
        coEvery { getFilterHttp3Snapshot() } returns true
        coEvery { getSelectedBrowsersOrNullSnapshot() } returns null
        coEvery { getUseSystemDnsOnTrustedEnabledSnapshot() } returns false
    }

    private val filterRepo: FilterListRepository = mockk(relaxed = true) {
        coEvery { loadAllEnabledFilters() } returns Result.success(10)
        every { domainCountFlow } returns MutableStateFlow(0)
    }

    private lateinit var controller: org.robolectric.android.controller.ServiceController<RootProxyService>

    @Before
    fun setUp() {
        startKoin {
            modules(module {
                single { prefs }
                single { filterRepo }
                single<DnsLogDao> { mockk(relaxed = true) }
                single<FirewallRuleDao> { mockk(relaxed = true) }
            })
        }
        mockkStatic(Tunnel::class)
        every { Tunnel.newEngine() } returns engine
        mockkStatic(Shell::class)
        every { Shell.cmd(*anyVararg()) } returns mockk { every { exec() } returns mockk(relaxed = true) }
        IptablesManager.shell = shell
        IptablesTunnelRules.clearActiveSpec()
        RootTproxyClient.isUdpTunnelActive = false
        controller = Robolectric.buildService(RootProxyService::class.java).create()
    }

    @After
    fun tearDown() {
        controller.destroy()
        IptablesTunnelRules.clearActiveSpec()
        RootTproxyClient.isUdpTunnelActive = false
        IptablesManager.shell = LibsuRootShell
        ServiceStateHack.reset()
        stopKoin()
        unmockkAll()
    }

    private fun command(action: String) {
        controller.withIntent(Intent(app, RootProxyService::class.java).setAction(action)).startCommand(0, 1)
    }

    @Test
    fun `retry after iptables failure restores Tailscale and WebRTC state`() {
        failFirstNatCheck = true
        var tsActive = false
        every { engine.configureTailscale(any(), any(), any()) } answers {
            tsActive = true
            """{"node_key":"k","machine_key":"m"}"""
        }
        every { engine.stop() } answers { tsActive = false }
        every { engine.isTailscaleActive } answers { tsActive }
        every { engine.tailscaleRoutesJSON } returns """{"ipv4":["100.64.0.0/10"],"ipv6":[],"exitNodeActive":false}"""
        coEvery { prefs.getBlockWebRtcLeakSnapshot() } returns true
        coEvery { prefs.tailscale.isEnabledSnapshot() } returns true
        coEvery { prefs.tailscale.getStateJsonSnapshot() } returns """{"node_key":"k","machine_key":"m"}"""
        coEvery { prefs.tailscale.getControlUrlSnapshot() } returns "https://controlplane.tailscale.com"
        coEvery { prefs.tailscale.getAuthKeySnapshot() } returns ""

        command(RootProxyService.ACTION_START)
        awaitTrue(timeoutMs = 5_000, message = "RUNNING after retry") {
            RootProxyService.isRunning && RootProxyService.startTimestamp > 0
        }

        verify(atLeast = 2) { engine.configureTailscale(any(), any(), any()) }
        assertTrue(shell.commands.any { it.contains("BLOCKADS_TUNNEL_NAT") && it.contains("100.64.0.0/10") })
        assertTrue(shell.commands.any { it.contains("BLOCKADS_STUN") && it.contains("--dport 3478 -j REJECT") })
    }

    @Test
    fun `stop during STARTING cancels startup and ends STOPPED`() {
        val entered = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        coEvery { filterRepo.loadWhitelist() } coAnswers {
            entered.complete(Unit)
            gate.await()
        }

        command(RootProxyService.ACTION_START)
        awaitTrue(message = "startup reached loadWhitelist") { entered.isCompleted }

        command(RootProxyService.ACTION_STOP)
        gate.complete(Unit)

        awaitTrue(message = "root proxy stopped") { RootProxyService.state.value == VpnState.STOPPED }
        assertEquals(VpnState.STOPPED, RootProxyService.state.value)
    }

    @Test
    fun `start during STOPPING waits for teardown and ends RUNNING`() {
        command(RootProxyService.ACTION_START)
        awaitTrue(message = "initial running") { RootProxyService.isRunning }

        val stopEntered = CompletableDeferred<Unit>()
        val stopGate = CompletableDeferred<Unit>()
        every { engine.stop() } answers {
            stopEntered.complete(Unit)
            kotlinx.coroutines.runBlocking { stopGate.await() }
        }

        command(RootProxyService.ACTION_STOP)
        awaitTrue(message = "stop entered engine.stop()") { stopEntered.isCompleted }

        command(RootProxyService.ACTION_START)
        stopGate.complete(Unit)

        awaitTrue(timeoutMs = 5_000, message = "restarted to RUNNING after stop finished") {
            RootProxyService.isRunning
        }
        assertEquals(VpnState.RUNNING, RootProxyService.state.value)
    }

    @Test
    fun `stop during RESTARTING cancels pending restart and ends STOPPED`() {
        command(RootProxyService.ACTION_START)
        awaitTrue(message = "initial running") { RootProxyService.isRunning }

        val stopEntered = CompletableDeferred<Unit>()
        val stopGate = CompletableDeferred<Unit>()
        every { engine.stop() } answers {
            stopEntered.complete(Unit)
            kotlinx.coroutines.runBlocking { stopGate.await() }
        }

        command(RootProxyService.ACTION_RESTART)
        awaitTrue(message = "restart entered engine.stop()") { stopEntered.isCompleted }

        command(RootProxyService.ACTION_STOP)
        stopGate.complete(Unit)

        awaitTrue(timeoutMs = 5_000, message = "stopped after cancelled restart") {
            RootProxyService.state.value == VpnState.STOPPED
        }
        assertEquals(VpnState.STOPPED, RootProxyService.state.value)
    }

    @Test
    fun `RootTproxyClient clears isUdpTunnelActive on stopUdpTunnel and stop`() {
        RootTproxyClient.isUdpTunnelActive = true
        RootTproxyClient.stopUdpTunnel()
        assertFalse(RootTproxyClient.isUdpTunnelActive)

        RootTproxyClient.isUdpTunnelActive = true
        RootTproxyClient.stop(app)
        assertFalse(RootTproxyClient.isUdpTunnelActive)
    }

    @Test
    fun `live watchers recover when RootTproxyClient udp tunnel drops and fall back cleanly on failure`() {
        mockkObject(RootTproxyClient)
        var shouldSucceed = true
        coEvery {
            RootTproxyClient.startUdpTunnel(any(), any(), any(), any(), any())
        } answers {
            RootTproxyClient.isUdpTunnelActive = shouldSucceed
            shouldSucceed
        }

        every { engine.isTailscaleActive } returns true
        every { engine.tailscaleRoutesJSON } returns """{"ipv4":["100.64.0.0/10"],"ipv6":[],"exitNodeActive":false}"""

        val helper = RootProxyConfigHelper(
            context = app,
            appPrefs = prefs,
            filterRepo = filterRepo,
            dnsResolver = UpstreamDnsResolver(app, prefs),
        )
        val adapterScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val adapter = GoTunnelAdapter(
            context = app,
            filterRepo = filterRepo,
            dnsLogDao = mockk(relaxed = true),
            scope = adapterScope,
            appNameResolver = AppNameResolver(app),
            firewallManagerProvider = { null },
            recordLogProvider = { false },
        )
        val watcherScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            helper.startLiveWatchers(
                scope = watcherScope,
                goTunnelAdapter = adapter,
                whitelistUidsProvider = { emptyList() },
                proxyOutboundActiveProvider = { false },
                canUseRootServiceTproxy = true,
            )

            awaitTrue(message = "initial UDP TPROXY enabled") {
                IptablesTunnelRules.activeSpec?.enableUdpTproxy == true
            }
            coVerify(exactly = 1) { RootTproxyClient.startUdpTunnel(any(), any(), any(), any(), any()) }

            // Simulate RootTproxyDnsService disconnecting and recovery failing on next attempt.
            shouldSucceed = false
            RootTproxyClient.isUdpTunnelActive = false

            awaitTrue(timeoutMs = 5_000, message = "UDP TPROXY stripped after relay loss") {
                val spec = IptablesTunnelRules.activeSpec
                spec != null && !spec.enableUdpTproxy
            }
            coVerify(atLeast = 2) { RootTproxyClient.startUdpTunnel(any(), any(), any(), any(), any()) }
            assertNotNull(IptablesTunnelRules.activeSpec)
        } finally {
            watcherScope.cancel()
            adapterScope.cancel()
            helper.tailscaleCoordinator.stopMonitor()
        }
    }
}
