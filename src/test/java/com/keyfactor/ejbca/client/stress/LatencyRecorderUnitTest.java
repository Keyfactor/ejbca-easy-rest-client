/*************************************************************************
 *                                                                       *
 *  Keyfactor Community                                                  *
 *                                                                       *
 *  This software is free software; you can redistribute it and/or       *
 *  modify it under the terms of the GNU Lesser General Public           *
 *  License as published by the Free Software Foundation; either         *
 *  version 2.1 of the License, or any later version.                    *
 *                                                                       *
 *  See terms of license at gnu.org.                                     *
 *                                                                       *
 *************************************************************************/
package com.keyfactor.ejbca.client.stress;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

/**
 * Tests that {@link LatencyRecorder} reports latencies in milliseconds with the precision of its histogram.
 */
public class LatencyRecorderUnitTest {

	@Test
	public void summarizesRecordedLatencies() {
		final LatencyRecorder recorder = new LatencyRecorder();
		for (int millis = 1; millis <= 100; millis++) {
			recorder.recordNanos(TimeUnit.MILLISECONDS.toNanos(millis));
		}
		final LatencyRecorder.Summary summary = recorder.summarize();
		assertEquals(100, summary.count());
		assertEquals(1.0, summary.min(), 0.001);
		assertEquals(50.5, summary.mean(), 0.1);
		assertEquals(50.0, summary.p50(), 0.1);
		assertEquals(95.0, summary.p95(), 0.1);
		assertEquals(99.0, summary.p99(), 0.1);
		assertEquals(100.0, summary.max(), 0.1);
	}

	@Test
	public void keepsMicrosecondPrecision() {
		final LatencyRecorder recorder = new LatencyRecorder();
		recorder.recordNanos(TimeUnit.MICROSECONDS.toNanos(250));
		assertEquals("0.250", LatencyRecorder.Summary.format(recorder.summarize().p50()));
	}

	@Test
	public void summaryOfNothingIsZero() {
		final LatencyRecorder.Summary summary = new LatencyRecorder().summarize();
		assertEquals(0, summary.count());
		assertEquals("0.000,0.000,0.000,0.000,0.000,0.000", summary.toCsv());
		assertEquals(List.of("  Min:  0.000", "  Mean: 0.000", "  P50:  0.000", "  P95:  0.000", "  P99:  0.000",
				"  Max:  0.000"), summary.toReportLines());
	}
}
