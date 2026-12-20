package org.stayturgid.agent

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Pure JVM tests for [LocateSoundSession] screen-on stopping and unconditional teardown. */
class LocateSoundTest {
    private class Recorder(private val onStopPlayer: () -> Unit = {}) {
        val events = mutableListOf<String>()

        fun session(): LocateSoundSession =
            LocateSoundSession(
                cancelLease = { events.add("cancelLease") },
                stopPlayer = {
                    events.add("stopPlayer")
                    onStopPlayer()
                },
                cancelVibrator = { events.add("cancelVibrator") },
                restoreVolume = { events.add("restoreVolume") },
            )
    }

    @Test
    fun screenOnStopsActiveForcedLocateSound() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying(force = true)
        assertTrue(session.isPlaying())
        assertTrue(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }

    @Test
    fun screenOnLeavesUnforcedBatteryAlarmPlaying() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying(force = false)
        assertTrue(session.isPlaying())
        assertFalse(session.stopOnScreenOn())
        assertTrue(session.isPlaying())
        assertTrue(recorder.events.isEmpty())

        session.stop()
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }

    @Test
    fun renewalSwitchingForceUpdatesScreenOnBehavior() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying(force = false)
        assertFalse(session.stopOnScreenOn())

        // Escalating a playing battery alarm to an explicit ring enables screen-on stop.
        session.markPlaying(force = true)
        assertTrue(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )

        // Downgrading a playing ring on renewal to force=false disables screen-on stop.
        recorder.events.clear()
        session.markPlaying(force = true)
        session.markPlaying(force = false)
        assertFalse(session.stopOnScreenOn())
        assertTrue(session.isPlaying())
        assertTrue(recorder.events.isEmpty())
    }

    @Test
    fun stopStillCancelsVibratorAndRestoresVolumeWhenStopPlayerThrows() {
        val recorder = Recorder(onStopPlayer = { throw IllegalStateException("player error") })
        val session = recorder.session()

        session.markPlaying(force = true)
        assertThrows(IllegalStateException::class.java) { session.stop() }
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
        assertFalse(session.stopOnScreenOn())
    }

    @Test
    fun screenOnIsNoOpWhenNothingIsPlaying() {
        val recorder = Recorder()
        val session = recorder.session()

        assertFalse(session.isPlaying())
        assertFalse(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertTrue(recorder.events.isEmpty())
    }

    @Test
    fun repeatedScreenOnAfterStopIsNoOp() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying(force = true)
        assertTrue(session.stopOnScreenOn())
        val afterFirstStop = recorder.events.size

        assertFalse(session.stopOnScreenOn())
        assertEquals(afterFirstStop, recorder.events.size)
    }

    @Test
    fun screenOnStopsAgainAfterPlaybackRestarts() {
        val recorder = Recorder()
        val session = recorder.session()

        session.markPlaying(force = true)
        session.stop()
        recorder.events.clear()

        session.markPlaying(force = true)
        assertTrue(session.stopOnScreenOn())
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }

    @Test
    fun explicitStopTearsDownEvenBeforeMarkPlaying() {
        val recorder = Recorder()
        val session = recorder.session()

        session.stop()
        assertFalse(session.isPlaying())
        assertEquals(
            listOf("cancelLease", "stopPlayer", "cancelVibrator", "restoreVolume"),
            recorder.events,
        )
    }
}
