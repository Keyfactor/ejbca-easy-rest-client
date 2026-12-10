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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;
import org.junit.jupiter.api.Test;

import com.keyfactor.ejbca.client.LogCapture;

/**
 * Tests that {@link FailureTracker} counts failures by category, keeps only the first messages and logs each category
 * at most once per interval.
 */
public class FailureTrackerUnitTest {

	private static final Logger log = Logger.getLogger(FailureTrackerUnitTest.class);

	@Test
	public void countsFailuresByCategoryAndKeepsTheFirstMessages() {
		final FailureTracker tracker = new FailureTracker(log, 2, 60_000);
		tracker.record("HTTP 404", "first");
		tracker.record("HTTP 500", "second");
		tracker.record("HTTP 500", "third");
		tracker.record("HTTP 500", "fourth");
		assertEquals(4, tracker.getTotal());
		final Map<String, Long> expected = new LinkedHashMap<>();
		expected.put("HTTP 500", 3L);
		expected.put("HTTP 404", 1L);
		assertEquals(expected, tracker.getCountsByCategory());
		assertEquals(new ArrayList<>(expected.keySet()), new ArrayList<>(tracker.getCountsByCategory().keySet()));
		assertEquals(List.of("first", "second"), tracker.getSamples());
	}

	@Test
	public void logsEachCategoryOnlyOncePerInterval() {
		try (LogCapture capture = new LogCapture(FailureTrackerUnitTest.class)) {
			final FailureTracker tracker = new FailureTracker(log, 100, 60_000);
			for (int i = 0; i < 50; i++) {
				tracker.record("HTTP 500", "server error " + i);
			}
			tracker.record("HTTP 404", "not found");
			final String output = capture.getOutput();
			assertEquals(2, output.lines().count(), output);
			assertTrue(output.contains(
					"server error 0 [HTTP 500: 1 so far; further failures like this are logged at most every 60 s]"),
					output);
			assertTrue(output.contains("not found [HTTP 404"), output);
		}
	}

	@Test
	public void logsAgainOnceTheIntervalHasPassed() {
		try (LogCapture capture = new LogCapture(FailureTrackerUnitTest.class)) {
			final FailureTracker tracker = new FailureTracker(log, 100, 0);
			tracker.record("HTTP 500", "one");
			tracker.record("HTTP 500", "two");
			final String output = capture.getOutput();
			assertEquals(2, output.lines().count(), output);
			assertTrue(output.contains("one [HTTP 500: 1 so far; further failures like this"), output);
			assertTrue(output.contains("two [HTTP 500: 2 so far]"), output);
		}
	}

	@Test
	public void explainsTheLimitOnceEvenIfOthersFailedFirst() throws Exception {
		try (LogCapture capture = new LogCapture(FailureTrackerUnitTest.class)) {
			final FailureTracker tracker = new FailureTracker(log, 100, 60_000);
			// Many threads failing at once, as when the server starts rejecting every request
			final Thread[] threads = new Thread[8];
			for (int i = 0; i < threads.length; i++) {
				final int number = i;
				threads[i] = new Thread(() -> tracker.record("HTTP 400", "rejected " + number));
				threads[i].start();
			}
			for (Thread thread : threads) {
				thread.join();
			}
			final String output = capture.getOutput();
			assertEquals(1, output.lines().count(), output);
			assertTrue(output.contains("further failures like this are logged at most every 60 s"), output);
		}
	}

	@Test
	public void reportListsCountsAndKeptMessages() {
		final FailureTracker tracker = new FailureTracker(log, 1, 60_000);
		tracker.record("HTTP 500", "first");
		tracker.record("HTTP 500", "second");
		final List<String> lines = new ArrayList<>();
		tracker.report("Failed requests", lines::add);
		assertEquals(List.of("", "Failed requests: 2", "  HTTP 500: 2", "The first 1 failures:", "  first"), lines);
	}

	@Test
	public void reportIsEmptyWithoutFailures() {
		final List<String> lines = new ArrayList<>();
		new FailureTracker(log).report("Failed requests", lines::add);
		assertTrue(lines.isEmpty());
	}
}
