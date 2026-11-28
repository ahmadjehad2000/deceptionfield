# Follow your first finding in Deceptionfield

A test client opened an SMB share and read a synthetic records register. This walkthrough follows that read from the investigation queue to its source observation, then records what the analyst will check next.

**Synthetic local demonstration.** These screens come from an installed Deceptionfield 2.0.2 manager. The sandbox contains a replay of a real Samba test capture. To follow along, sign in with an analyst account that can see the sandbox site.

## 1. Open the case

Select **Investigations**. If you have access to more than one site, choose **sandbox** under **Site** and select **Switch**. In **Cases**, select **Synthetic SMB record read**. The detail panel shows case **RF-1**, the **Records** owner, and the time the sensor saw the read.

![Deceptionfield case RF-1. The Evidence timeline shows the synthetic file read and the register link.](walkthrough/case.png)

On a phone the case fills the screen. **Back to cases** returns to the queue. [Mobile case view](walkthrough/case-mobile.png)

## 2. Check what the sensor saw

Under **Evidence**, select **register**. The observation shows **synthetic_file · read** on sensor **smb-qa**, listener **archive**, revision **20201**. **Observed UTC** is when the test client read the file. **Ingested UTC** is when this manager received the replay. The transport peer is the loopback address; the reader’s identity is unknown. The **archive · queued** entry means delivery is still pending.

![Source observation for the SMB read, showing its UUID, timestamps, placement, revision and queued delivery.](walkthrough/observation.png)

## 3. Record the next action

Use your browser’s **Back** button to return to the case. Select **Accept for triage**, then **Record next action**. Enter “Confirm with Records whether the test read was expected.” Select **Save next action**. The case now displays your note beside **Accepted**.

The capture contained 11 observations. Replaying it twice produced 11 stored observations and one finding. [Capture and browser verification](walkthrough/receipt.json)
