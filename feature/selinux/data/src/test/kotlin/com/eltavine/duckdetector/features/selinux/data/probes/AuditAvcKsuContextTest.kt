/*
 * Copyright 2026 Duck Apps Contributor
 * If you have any questions, suggestions, or other inquiries, please email Eltavine <me@eltavine.com>.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.eltavine.duckdetector.features.selinux.data.probes

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditAvcKsuContextTest {

    private val probe = AuditAvcSideChannelProbe()

    @Test
    fun `ordinary process name does not hide a KSU target context`() {
        val hit = probe.evaluateSuspiciousActors(avc()).hits.single()

        assertEquals("su-related AVC", hit.label)
        assertEquals("tcontext=u:r:ksu:s0", hit.value)
        assertFalse(hit.strongSignal)
    }

    @Test
    fun `KSU source context retains its direction`() {
        val hit = probe.evaluateSuspiciousActors(
            avc(scontext = "u:r:ksu:s0", tcontext = "u:r:init:s0"),
        ).hits.single()

        assertEquals("scontext=u:r:ksu:s0", hit.value)
        assertFalse(hit.strongSignal)
    }

    @Test
    fun `KSU context does not require comm or exe and target takes precedence`() {
        assertEquals("tcontext=u:r:ksu:s0", probe.evaluateSuspiciousActors(
            avc(fields = "", scontext = "u:r:ksu:s0"),
        ).hits.single().value)
    }

    @Test
    fun `KSU process context may carry MLS categories`() {
        listOf("u:r:ksu:s0:c1,c2", "u:r:ksu:s0:c0.c1023").forEach { context ->
            val hit = probe.evaluateSuspiciousActors(avc(tcontext = context)).hits.single()
            assertEquals("tcontext=$context", hit.value)
        }
    }

    @Test
    fun `file types near matches and malformed labels are not KSU process contexts`() {
        listOf(
            "u:object_r:ksu_file:s0",
            "u:object_r:ksu:s0",
            "u:r:ksu_file:s0",
            "u:r:my_ksu:s0",
            "u:r:ksu_helper:s0",
            "u:r:kernelsu:s0",
            "u:r:KSU:s0",
            "u:r:ksu:s0garbage",
            "u:r:ksu:s0:",
            "u:r:ksu:s0:c1,",
            "u:r:ksu",
            "\"u:r:ksu:s0\"",
        ).forEach { context ->
            assertTrue(context, probe.evaluateSuspiciousActors(avc(tcontext = context)).hits.isEmpty())
        }
    }

    @Test
    fun `quoted values and prefixed field names do not impersonate contexts`() {
        listOf(
            """comm="tcontext=u:r:ksu:s0"""",
            """comm="worker tcontext=u:r:ksu:s0 suffix"""",
            """name="scontext=u:r:ksu:s0"""",
            """path="/tmp/ tcontext=u:r:ksu:s0 suffix"""",
            """exe="/tmp/ scontext=u:r:ksu:s0 suffix"""",
            """comm="worker scontext=u:r:ksu:s0 suffix"junk""",
            """path="/tmp/ tcontext=u:r:ksu:s0 suffix"junk""",
            "other_tcontext=u:r:ksu:s0",
            "other_scontext=u:r:ksu:s0",
        ).forEach { fields ->
            assertTrue(fields, probe.evaluateSuspiciousActors(
                avc(fields = fields, tcontext = "u:r:init:s0"),
            ).hits.isEmpty())
        }
    }

    @Test
    fun `quoted lookalike does not mask the actual KSU context`() {
        val hit = probe.evaluateSuspiciousActors(
            avc(fields = """name="tcontext=u:r:init:s0" comm="worker""""),
        ).hits.single()

        assertEquals("tcontext=u:r:ksu:s0", hit.value)
    }

    @Test
    fun `unfinished quoted value does not expose contexts in its tail`() {
        assertTrue(probe.evaluateSuspiciousActors(
            avc(fields = "comm=\"unfinished"),
        ).hits.isEmpty())
    }

    @Test
    fun `duplicate context fields do not supply new KSU evidence`() {
        assertTrue(probe.evaluateSuspiciousActors(
            avc(fields = "tcontext=u:r:init:s0"),
        ).hits.isEmpty())
        assertTrue(probe.evaluateSuspiciousActors(
            avc(fields = "scontext=u:r:init:s0", scontext = "u:r:ksu:s0", tcontext = "u:r:init:s0"),
        ).hits.isEmpty())
    }

    @Test
    fun `KSU context still requires a canonical AVC denial`() {
        val line = avc()
        listOf(
            line.replace("type=1400", "type=1300"),
            line.replace("audit(0.0:123):", ""),
            line.replace("avc: denied", "avc: granted"),
            line.replace("tclass=dir", ""),
            "KSU context u:r:ksu:s0 mentioned in application output",
        ).forEach { malformed ->
            assertTrue(probe.evaluateSuspiciousActors(malformed).hits.isEmpty())
        }
    }

    @Test
    fun `existing actor evidence retains precedence and KSU lines share hit bounds`() {
        assertEquals("comm=ksud", probe.evaluateSuspiciousActors(
            avc(fields = """comm="ksud""""),
        ).hits.single().value)
        assertEquals("exe=/data/adb/ksud", probe.evaluateSuspiciousActors(
            avc(fields = """comm="worker" exe="/data/adb/ksud""""),
        ).hits.single().value)

        val line = avc()
        val output = listOf(line, line, line.replace(":123)", ":124)"),
            line.replace(":123)", ":125)"), line.replace(":123)", ":126)")).joinToString("\n")
        assertEquals(3, probe.evaluateSuspiciousActors(output).hits.size)
    }

    private fun avc(
        fields: String = """comm="worker" path="/proc/42"""",
        scontext: String = "u:r:untrusted_app:s0:c1,c2",
        tcontext: String = "u:r:ksu:s0",
    ): String = """type=1400 audit(0.0:123): avc: denied { getattr } for $fields scontext=$scontext tcontext=$tcontext tclass=dir permissive=0"""
}
