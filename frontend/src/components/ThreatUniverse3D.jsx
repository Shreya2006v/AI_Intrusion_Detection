import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { Canvas, extend, useFrame, useThree } from "@react-three/fiber";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

extend({ OrbitControls });

const DEFAULT_CAM = new THREE.Vector3(9.4, 8.0, 14.8);
const DEFAULT_TARGET = new THREE.Vector3(0.2, -0.2, -2.6);

const DISTRICTS = [
  { key: "auth", label: "Auth Services", cx: -5.0, cz: 0.0, size: [5.6, 0.16, 5.8] },
  { key: "web", label: "Web & Portal", cx: 5.5, cz: -0.4, size: [5.6, 0.16, 5.8] },
  { key: "edge", label: "Edge & Other", cx: -0.5, cz: -7.2, size: [7.8, 0.16, 5.2] },
];

const DISTRICT_CENTERS = Object.fromEntries(DISTRICTS.map((d) => [d.key, { cx: d.cx, cz: d.cz }]));

const CATEGORY_LABELS = {
  sqli: "SQL Injection",
  xss: "XSS Probe",
  path_traversal: "Path Traversal",
  auth_failure_burst: "Auth Failure Burst",
  auth_request_burst: "Auth Request Burst",
  dir_scan: "Directory Scan",
};

const THEME_PALETTES = {
  dark: {
    bg: "#0c0e12",
    fogDensity: 0.014,
    hemiSky: "#cbd5e1",
    hemiGround: "#0f172a",
    hemiIntensity: 0.9,
    ambientColor: "#1e293b",
    ambientIntensity: 0.4,
    keyColor: "#e2e8f0",
    keyIntensity: 1.75,
    rimColor: "#3b82f6",
    rimIntensity: 0.9,
    floorColor: "#0e1218",
    gridPrimary: "#1e2736",
    gridSecondary: "#141a24",
    platformColor: "#151b24",
    edgeColor: "#3b485e",
    pylonBody: "#161d28",
    plinthColor: "#1f2735",
    recentRing: "#38bdf8",
    labelBg: "rgba(19, 22, 28, 0.92)",
    labelBorder: "#323948",
    labelText: "#f3f4f6",
    sev: {
      Critical: "#ef4444",
      High: "#f97316",
      Medium: "#38bdf8",
      Low: "#64748b",
    },
  },
  light: {
    bg: "#f1f4f8",
    fogDensity: 0.01,
    hemiSky: "#ffffff",
    hemiGround: "#cbd5e1",
    hemiIntensity: 1.25,
    ambientColor: "#f8fafc",
    ambientIntensity: 0.45,
    keyColor: "#fffaf0",
    keyIntensity: 1.5,
    rimColor: "#93c5fd",
    rimIntensity: 0.65,
    floorColor: "#e8edf3",
    gridPrimary: "#cbd5e1",
    gridSecondary: "#dce3ec",
    platformColor: "#ffffff",
    edgeColor: "#94a3b8",
    pylonBody: "#f1f5f9",
    plinthColor: "#cbd5e1",
    recentRing: "#2563eb",
    labelBg: "rgba(255, 255, 255, 0.94)",
    labelBorder: "#cbd5e1",
    labelText: "#111827",
    sev: {
      Critical: "#dc2626",
      High: "#d97706",
      Medium: "#0284c7",
      Low: "#64748b",
    },
  },
};

function resolveDistrictKey(incident) {
  const cat = (incident.category || "").toLowerCase();
  const svc = (incident.target_service || "").toLowerCase();
  if (cat.includes("auth") || svc.includes("auth") || svc.includes("login") || svc.includes("oauth")) {
    return "auth";
  }
  if (cat === "sqli" || cat === "xss" || cat === "dir_scan" || svc.includes("web") || svc.includes("portal")) {
    return "web";
  }
  return "edge";
}

function layoutIncidentsInDistricts(incidents) {
  const buckets = { auth: [], web: [], edge: [] };
  for (const inc of incidents) {
    buckets[resolveDistrictKey(inc)].push(inc);
  }
  const positioned = [];
  for (const [key, list] of Object.entries(buckets)) {
    const center = DISTRICT_CENTERS[key];
    const cols = Math.max(1, Math.ceil(Math.sqrt(list.length)));
    list.forEach((inc, idx) => {
      const row = Math.floor(idx / cols);
      const col = idx % cols;
      const spacing = list.length > 4 ? 1.15 : 1.55;
      const offsetX = (col - (cols - 1) / 2) * spacing;
      const offsetZ = (row - (Math.ceil(list.length / cols) - 1) / 2) * spacing;
      positioned.push({
        incident: inc,
        pos: [center.cx + offsetX, 0, center.cz + offsetZ],
      });
    });
  }
  return { positioned, counts: { auth: buckets.auth.length, web: buckets.web.length, edge: buckets.edge.length } };
}

function usePrefersReducedMotion() {
  const [reducedMotion, setReducedMotion] = useState(() =>
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-reduced-motion: reduce)").matches
      : false
  );

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mql = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onChange = (event) => setReducedMotion(event.matches);
    mql.addEventListener("change", onChange);
    return () => mql.removeEventListener("change", onChange);
  }, []);

  return reducedMotion;
}

function CameraController({ selectedPos, resetToken, prefersReducedMotion }) {
  const { camera, gl, size } = useThree();
  const controlsRef = useRef(null);
  const args = useMemo(() => [camera, gl.domElement], [camera, gl.domElement]);

  const desiredCam = useRef(DEFAULT_CAM.clone());
  const desiredTarget = useRef(DEFAULT_TARGET.clone());
  const transitioning = useRef(false);
  const reducedMotionRef = useRef(prefersReducedMotion);

  useEffect(() => {
    reducedMotionRef.current = prefersReducedMotion;
  }, [prefersReducedMotion]);

  useEffect(() => {
    const ctrl = controlsRef.current;
    if (!ctrl) return;
    ctrl.target.copy(DEFAULT_TARGET);
    ctrl.update();
    const stopTransition = () => {
      transitioning.current = false;
    };
    ctrl.addEventListener("start", stopTransition);
    return () => ctrl.removeEventListener("start", stopTransition);
  }, []);

  useEffect(() => {
    if (selectedPos) {
      const p = new THREE.Vector3(...selectedPos);
      const isMobile = size.width < 768;
      const targetOffset = isMobile ? new THREE.Vector3(0, -0.4, 0) : new THREE.Vector3(1.5, 0.7, 0);
      desiredTarget.current.copy(p).add(targetOffset);
      desiredCam.current.copy(p).add(new THREE.Vector3(4.8, 4.4, 7.6));
      if (reducedMotionRef.current && controlsRef.current) {
        camera.position.copy(desiredCam.current);
        controlsRef.current.target.copy(desiredTarget.current);
        controlsRef.current.update();
        transitioning.current = false;
      } else {
        transitioning.current = true;
      }
    }
  }, [selectedPos, size.width, camera]);

  useEffect(() => {
    if (resetToken > 0) {
      desiredTarget.current.copy(DEFAULT_TARGET);
      desiredCam.current.copy(DEFAULT_CAM);
      if (reducedMotionRef.current && controlsRef.current) {
        camera.position.copy(DEFAULT_CAM);
        controlsRef.current.target.copy(DEFAULT_TARGET);
        controlsRef.current.update();
        transitioning.current = false;
      } else {
        transitioning.current = true;
      }
    }
  }, [resetToken, camera]);

  useFrame((_, delta) => {
    const ctrl = controlsRef.current;
    if (!ctrl) return;
    if (transitioning.current) {
      if (reducedMotionRef.current) {
        camera.position.copy(desiredCam.current);
        ctrl.target.copy(desiredTarget.current);
        transitioning.current = false;
      } else {
        const alpha = Math.min(1, delta * 3.8);
        camera.position.lerp(desiredCam.current, alpha);
        ctrl.target.lerp(desiredTarget.current, alpha);
        if (camera.position.distanceTo(desiredCam.current) < 0.06) {
          transitioning.current = false;
        }
      }
    }
    ctrl.update();
  });

  return (
    <orbitControls
      ref={controlsRef}
      args={args}
      enableDamping={!prefersReducedMotion}
      dampingFactor={0.06}
      enablePan
      minDistance={4.5}
      maxDistance={30}
      maxPolarAngle={Math.PI / 2 - 0.06}
    />
  );
}

function DistrictLabelPlaque({ text, position, palette }) {
  const texture = useMemo(() => {
    const canvas = document.createElement("canvas");
    canvas.width = 512;
    canvas.height = 112;
    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = palette.labelBg;
      ctx.strokeStyle = palette.labelBorder;
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.roundRect(8, 8, canvas.width - 16, canvas.height - 16, 16);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = palette.labelText;
      ctx.font = "600 34px Inter, -apple-system, BlinkMacSystemFont, sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(text, canvas.width / 2, canvas.height / 2);
    }
    const tex = new THREE.CanvasTexture(canvas);
    tex.colorSpace = THREE.SRGBColorSpace;
    return tex;
  }, [text, palette.labelBg, palette.labelBorder, palette.labelText]);

  useEffect(() => {
    return () => texture.dispose();
  }, [texture]);

  return (
    <mesh position={position} rotation={[-Math.PI / 2.6, 0, 0]}>
      <planeGeometry args={[3.4, 0.75]} />
      <meshBasicMaterial map={texture} transparent depthWrite={false} />
    </mesh>
  );
}

function ServiceDistrictPads({ palette, districtCounts }) {
  return (
    <group>
      <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -1.34, -4]} receiveShadow>
        <planeGeometry args={[96, 96]} />
        <meshStandardMaterial color={palette.floorColor} metalness={0.2} roughness={0.85} />
      </mesh>
      <gridHelper args={[64, 48, palette.gridPrimary, palette.gridSecondary]} position={[0, -1.33, -4]} />

      {DISTRICTS.map((d) => (
        <group key={d.key} position={[d.cx, -1.25, d.cz]}>
          <mesh receiveShadow castShadow>
            <boxGeometry args={d.size} />
            <meshStandardMaterial color={palette.platformColor} metalness={0.35} roughness={0.55} />
          </mesh>
          <mesh position={[0, d.size[1] / 2 + 0.01, 0]}>
            <boxGeometry args={[d.size[0], 0.015, d.size[2]]} />
            <meshBasicMaterial color={palette.edgeColor} wireframe transparent opacity={0.55} />
          </mesh>
          <DistrictLabelPlaque
            text={`${d.label} (${districtCounts[d.key] ?? 0})`}
            position={[0, 0.36, d.size[2] / 2 + 0.45]}
            palette={palette}
          />
        </group>
      ))}
    </group>
  );
}

function IncidentPylon({
  incident,
  pos,
  isSelected,
  isRecent,
  prefersReducedMotion,
  palette,
  onSelect,
  onHoverChange,
}) {
  const beaconRef = useRef(null);
  const [hovered, setHovered] = useState(false);
  const color = palette.sev[incident.severity] || palette.sev.Low;
  const score = Number(incident.risk_score ?? 40);
  const pylonHeight = 1.4 + (Math.min(100, Math.max(0, score)) / 100) * 2.2;

  useEffect(() => {
    document.body.style.cursor = hovered ? "pointer" : "auto";
    return () => {
      document.body.style.cursor = "auto";
    };
  }, [hovered]);

  useFrame((_, delta) => {
    if (beaconRef.current && isSelected && !prefersReducedMotion) {
      beaconRef.current.rotation.y += delta * 0.6;
    }
  });

  return (
    <group position={[pos[0], -1.16, pos[2]]}>
      <mesh position={[0, 0.09, 0]} castShadow receiveShadow>
        <boxGeometry args={[0.9, 0.18, 0.9]} />
        <meshStandardMaterial color={palette.plinthColor} metalness={0.5} roughness={0.4} />
      </mesh>

      <mesh
        position={[0, pylonHeight / 2 + 0.18, 0]}
        castShadow
        onClick={(e) => {
          e.stopPropagation();
          onSelect(incident.incident_id);
        }}
        onPointerOver={(e) => {
          e.stopPropagation();
          setHovered(true);
          onHoverChange({
            incident,
            x: e.nativeEvent?.clientX ?? 0,
            y: e.nativeEvent?.clientY ?? 0,
          });
        }}
        onPointerMove={(e) => {
          e.stopPropagation();
          onHoverChange({
            incident,
            x: e.nativeEvent?.clientX ?? 0,
            y: e.nativeEvent?.clientY ?? 0,
          });
        }}
        onPointerOut={() => {
          setHovered(false);
          onHoverChange(null);
        }}
      >
        <boxGeometry args={[0.4, pylonHeight, 0.4]} />
        <meshStandardMaterial
          color={palette.pylonBody}
          emissive={color}
          emissiveIntensity={isSelected ? 0.65 : hovered ? 0.48 : 0.34}
          metalness={0.55}
          roughness={0.3}
        />
      </mesh>

      <mesh position={[0, pylonHeight / 2 + 0.18, 0]}>
        <boxGeometry args={[0.58, pylonHeight + 0.12, 0.58]} />
        <meshBasicMaterial color={color} wireframe transparent opacity={isSelected ? 0.88 : 0.45} />
      </mesh>

      <mesh ref={beaconRef} position={[0, pylonHeight + 0.44, 0]}>
        <boxGeometry args={[0.24, 0.24, 0.24]} />
        <meshBasicMaterial color={color} transparent opacity={0.95} />
      </mesh>

      {isRecent && (
        <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, 0.02, 0]}>
          <ringGeometry args={[0.54, 0.63, 24]} />
          <meshBasicMaterial color={palette.recentRing} side={THREE.DoubleSide} transparent opacity={0.9} />
        </mesh>
      )}

      {isSelected && (
        <mesh position={[0, pylonHeight + 2.4, 0]}>
          <cylinderGeometry args={[0.02, 0.14, 4.2, 14, 1, true]} />
          <meshBasicMaterial color={color} transparent opacity={0.22} side={THREE.DoubleSide} depthWrite={false} />
        </mesh>
      )}
    </group>
  );
}

export default function ThreatUniverse3D({
  incidents,
  selectedId,
  recentIngestionId = null,
  resolvedTheme,
  resetToken,
  onSelectIncident,
  onClearSelection,
}) {
  const [contextLost, setContextLost] = useState(false);
  const [hoverInfo, setHoverInfo] = useState(null);
  const prefersReducedMotion = usePrefersReducedMotion();
  const palette = THEME_PALETTES[resolvedTheme === "light" ? "light" : "dark"];

  const { positioned, counts } = useMemo(() => layoutIncidentsInDistricts(incidents || []), [incidents]);
  const selectedEntry = useMemo(
    () => positioned.find((item) => item.incident.incident_id === selectedId) || null,
    [positioned, selectedId]
  );

  if (contextLost) {
    return (
      <div className="w-full h-full grid place-items-center bg-[var(--bg-ground)] text-[var(--text-secondary)] text-sm p-6 text-center">
        <div>
          <p className="font-medium text-[var(--text-primary)]">3D WebGL context was lost.</p>
          <button
            type="button"
            onClick={() => setContextLost(false)}
            className="mt-3 px-3 py-1.5 text-xs rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] text-[var(--text-primary)]"
          >
            Restore 3D Viewport
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="relative w-full h-full">
      <Canvas
        shadows="percentage"
        dpr={[1, 2]}
        camera={{ position: [DEFAULT_CAM.x, DEFAULT_CAM.y, DEFAULT_CAM.z], fov: 44, near: 0.1, far: 140 }}
        gl={{ antialias: true, powerPreference: "high-performance" }}
        onCreated={({ gl }) => {
          gl.domElement.addEventListener("webglcontextlost", (e) => {
            e.preventDefault();
            setContextLost(true);
          });
        }}
        onPointerMissed={(e) => {
          if (e.delta <= 3) onClearSelection();
        }}
      >
        <color attach="background" args={[palette.bg]} />
        <fogExp2 attach="fog" args={[palette.bg, palette.fogDensity]} />
        <hemisphereLight args={[palette.hemiSky, palette.hemiGround, palette.hemiIntensity]} />
        <ambientLight intensity={palette.ambientIntensity} color={palette.ambientColor} />
        <directionalLight
          position={[12, 18, 12]}
          intensity={palette.keyIntensity}
          color={palette.keyColor}
          castShadow
          shadow-mapSize={[1024, 1024]}
          shadow-camera-near={1}
          shadow-camera-far={50}
          shadow-camera-left={-16}
          shadow-camera-right={16}
          shadow-camera-top={16}
          shadow-camera-bottom={-16}
        />
        <directionalLight position={[-14, 10, -12]} intensity={palette.rimIntensity} color={palette.rimColor} />

        <ServiceDistrictPads palette={palette} districtCounts={counts} />

        {positioned.map(({ incident, pos }) => (
          <IncidentPylon
            key={incident.incident_id}
            incident={incident}
            pos={pos}
            isSelected={selectedId === incident.incident_id}
            isRecent={Boolean(recentIngestionId && incident.ingestion_id === recentIngestionId)}
            prefersReducedMotion={prefersReducedMotion}
            palette={palette}
            onSelect={onSelectIncident}
            onHoverChange={setHoverInfo}
          />
        ))}

        <CameraController
          selectedPos={selectedEntry ? selectedEntry.pos : null}
          resetToken={resetToken}
          prefersReducedMotion={prefersReducedMotion}
        />
      </Canvas>

      {/* Compact Severity & Encoding Legend */}
      <aside
        aria-label="Spatial View Legend"
        className="hidden md:block fixed bottom-4 right-4 z-10 bg-[var(--bg-surface)] border border-[var(--border-hairline)] rounded-lg px-3 py-2.5 shadow-sm text-[11px] pointer-events-none"
      >
        <div className="font-semibold text-[var(--text-primary)] mb-1.5">Spatial Encoding</div>
        <div className="flex items-center gap-3 text-[var(--text-secondary)]">
          {[
            ["Critical", palette.sev.Critical],
            ["High", palette.sev.High],
            ["Medium", palette.sev.Medium],
            ["Low", palette.sev.Low],
          ].map(([label, hex]) => (
            <span key={label} className="inline-flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: hex }} aria-hidden="true" />
              <span>{label}</span>
            </span>
          ))}
        </div>
        <div className="mt-1.5 text-[10px] text-[var(--text-muted)] font-mono">
          Height = Risk Score · Ring = Latest Ingest
        </div>
      </aside>

      {/* Hover Incident Tooltip */}
      {hoverInfo && (
        <div
          role="tooltip"
          className="fixed z-30 pointer-events-none bg-[var(--bg-surface)] border border-[var(--border-strong)] rounded-lg px-3 py-2 shadow-xl text-xs max-w-[260px]"
          style={{
            left: Math.min(hoverInfo.x + 14, (typeof window !== "undefined" ? window.innerWidth : 1200) - 275),
            top: Math.max(56, Math.min(hoverInfo.y - 12, (typeof window !== "undefined" ? window.innerHeight : 800) - 96)),
          }}
        >
          <div className="flex items-center justify-between gap-2">
            <span
              className="text-[10px] font-semibold px-1.5 py-0.5 rounded"
              style={{
                color: palette.sev[hoverInfo.incident.severity] || palette.sev.Low,
                border: `1px solid ${palette.sev[hoverInfo.incident.severity] || palette.sev.Low}`,
              }}
            >
              {hoverInfo.incident.severity}
            </span>
            <span className="font-mono tabular-nums font-semibold text-[var(--text-primary)]">
              {hoverInfo.incident.risk_score}/100
            </span>
          </div>
          <div className="font-medium text-[var(--text-primary)] mt-1 truncate">
            {CATEGORY_LABELS[hoverInfo.incident.category] || hoverInfo.incident.title}
          </div>
          <div className="font-mono text-[11px] text-[var(--text-muted)] mt-0.5 truncate">
            {hoverInfo.incident.src_ip} → {hoverInfo.incident.target_service}
          </div>
        </div>
      )}
    </div>
  );
}
