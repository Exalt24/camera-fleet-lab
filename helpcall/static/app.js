"use strict";
const $ = (id) => document.getElementById(id);
let token, peer, local = [], channel, done = false;

const say = (text) => { $("status").textContent = text; };

async function call(path, body) {
  const response = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

async function microphone() {
  try {
    return (await navigator.mediaDevices.getUserMedia({ audio: true })).getAudioTracks();
  } catch {
    return []; // the call still works without a voice
  }
}

function connect() {
  peer = new RTCPeerConnection();
  peer.onicecandidate = ({ candidate }) => { if (candidate) call("/messages", { type: "candidate", candidate }); };
  peer.onconnectionstatechange = () => { if (peer.connectionState === "connected") say("Connected"); };
  for (const track of local) peer.addTrack(track, new MediaStream([track]));
}

function show(stream) {
  $("video").srcObject = stream;
  $("stage").hidden = false;
}

function point({ x, y }) {
  const dot = $("dot");
  dot.style.left = `${x * 100}%`;
  dot.style.top = `${y * 100}%`;
  dot.hidden = false;
}

async function handle(message) {
  if (message.type === "joined") {
    connect();
    channel = peer.createDataChannel("pointer");
    channel.onmessage = ({ data }) => point(JSON.parse(data));
    await peer.setLocalDescription(await peer.createOffer());
    await call("/messages", { type: "offer", sdp: peer.localDescription.sdp });
  } else if (message.type === "offer") {
    local = await microphone();
    connect();
    peer.ontrack = ({ track }) => {
      if (track.kind === "video") show(new MediaStream([track]));
      else $("voice").srcObject = new MediaStream([track]);
    };
    peer.ondatachannel = (event) => { channel = event.channel; };
    await peer.setRemoteDescription({ type: "offer", sdp: message.sdp });
    await peer.setLocalDescription(await peer.createAnswer());
    await call("/messages", { type: "answer", sdp: peer.localDescription.sdp });
  } else if (message.type === "answer") {
    peer.ontrack = ({ track }) => { $("voice").srcObject = new MediaStream([track]); };
    await peer.setRemoteDescription({ type: "answer", sdp: message.sdp });
  } else if (message.type === "candidate") {
    await peer.addIceCandidate(message.candidate);
  } else if (message.type === "ended") {
    finish("The other person ended the call");
  }
}

async function listen() {
  let next = 0;
  while (!done) {
    try {
      const data = await call(`/messages?after=${next}`);
      next = data.next;
      for (const message of data.messages) await handle(message);
    } catch (error) {
      if (!done) finish(error.message);
    }
  }
}

function finish(text) {
  done = true;
  for (const track of local) track.stop();
  if (peer) peer.close();
  $("video").srcObject = null;
  $("stage").hidden = true;
  $("stop").hidden = true;
  $("code").textContent = "";
  say(text);
}

function begin() {
  $("start").hidden = true;
  $("stop").hidden = false;
  listen();
}

$("ask").onclick = async () => {
  let screen;
  try {
    screen = await navigator.mediaDevices.getDisplayMedia({ video: true });
  } catch {
    say("Nothing is shared until you pick a screen");
    return;
  }
  const [picture] = screen.getVideoTracks();
  picture.onended = () => $("stop").click();
  local = [picture, ...(await microphone())];
  const room = await call("/rooms", {});
  token = room.token;
  show(new MediaStream([picture]));
  $("code").textContent = room.code;
  say("Read this code to your helper");
  begin();
};

$("join").onclick = async () => {
  try {
    token = (await call("/join", { code: $("joincode").value.trim() })).token;
  } catch (error) {
    say(error.message);
    return;
  }
  say("Connecting");
  begin();
};

$("video").onclick = (event) => {
  if (!channel || channel.readyState !== "open") return;
  const box = $("video").getBoundingClientRect();
  channel.send(JSON.stringify({ x: (event.clientX - box.left) / box.width, y: (event.clientY - box.top) / box.height }));
};

$("stop").onclick = async () => {
  if (done) return;
  done = true;
  try { await call("/end", {}); } catch { /* the room is already gone */ }
  finish("Call ended, your screen is no longer shared");
};
