(function(){var ds=document.querySelectorAll(".navdrop");if(!ds.length)return;
function shut(except){ds.forEach(function(d){if(d!==except)set(d,false);});}
function set(d,o){d.classList.toggle("open",o);d.querySelector(".dropbtn").setAttribute("aria-expanded",o?"true":"false");}
ds.forEach(function(d){var bt=d.querySelector(".dropbtn");
bt.addEventListener("click",function(e){e.stopPropagation();var o=!d.classList.contains("open");shut(d);set(d,o);});
d.addEventListener("keydown",function(e){if(e.key==="Escape"&&d.classList.contains("open")){set(d,false);bt.focus();e.stopPropagation();}});
d.addEventListener("focusout",function(e){if(!d.contains(e.relatedTarget))set(d,false);});});
document.addEventListener("click",function(e){ds.forEach(function(d){if(!d.contains(e.target))set(d,false);});});})();
